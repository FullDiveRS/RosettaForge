using RosettaForge.Core.Binary;
using RosettaForge.Core.Ir;

namespace RosettaForge.Core.Meta;

public sealed class CliType
{
    public uint Rid;
    public string Name = "";
    public string Namespace = "";
    public uint Flags;
    public List<CliMethod> Methods = new();
    public string FullName => string.IsNullOrEmpty(Namespace) ? Name : Namespace + "." + Name;
}

public sealed class CliMethod
{
    public uint Rid;
    public string Name = "";
    public uint Token;
    public uint Rva;
    public uint Flags;
    public PType ReturnType = PType.Unknown;
    public List<PParam> Params = new();
    public List<PVarDecl>? Locals;
    public ulong FileOffset;
    public int IlSize;
    public bool IsStatic;
    public CliType Owner = null!;
}

/// <summary>ECMA-335 metadata reader for managed assemblies (PE/CLI).</summary>
public sealed class CliImage
{
    public PeFile Pe;
    public List<CliType> Types = new();
    public uint EntryPointToken;

    private byte[] _meta = Array.Empty<byte>();
    private int _rootOff;
    private int _stringsOff = -1, _usOff = -1, _blobOff = -1, _guidOff = -1;
    private int _tablesOff = -1;
    private bool _heapS, _heapG, _heapB;
    private uint[] _rowCount = new uint[64];
    private long[] _tableOff = new long[64];

    private CliImage(PeFile pe) { Pe = pe; }

    public static CliImage? TryCreate(PeFile pe)
    {
        try
        {
            var img = new CliImage(pe);
            img.Parse();
            return img.Types.Count > 0 ? img : null;
        }
        catch { return null; }
    }

    private void Parse()
    {
        if (!Pe.DataDirectories.TryGetValue(14, out var clr) || clr.Rva == 0) throw new InvalidDataException("no CLR");
        if (!Pe.TryRvaToFileOffset(clr.Rva, out long cliOff)) throw new InvalidDataException("no CLI header");
        uint metaRva = Pe.U32(cliOff + 8);   // metadata RVA lives at CLI header + 8
        uint metaSize = Pe.U32(cliOff + 12);
        EntryPointToken = Pe.U32(cliOff + 20);
        if (!Pe.TryRvaToFileOffset(metaRva, out long metaOff)) throw new InvalidDataException("no metadata");

        _meta = Pe.ReadBytes(metaOff, (int)Math.Min(metaSize, 64u << 20));
        if (_meta.Length < 16 || U32(0) != 0x424A5342) throw new InvalidDataException("bad BSJB");

        uint verLen = U32(12);
        _rootOff = 16 + (int)verLen;
        ushort nStreams = U16(_rootOff + 2);
        int pos = _rootOff + 4;

        for (int i = 0; i < nStreams; i++)
        {
            uint off = U32(pos), size = U32(pos + 4);
            int p = pos + 8, e = p;
            while (e < _meta.Length && _meta[e] != 0) e++;
            var name = System.Text.Encoding.ASCII.GetString(_meta, p, Math.Min(e - p, 16));
            int nameLen = e - p + 1;
            pos = e + 1 + ((4 - (nameLen % 4)) % 4);

            // ECMA-335: stream offsets are relative to the metadata root (BSJB start)
            int abs = (int)off;
            switch (name)
            {
                case "#Strings": _stringsOff = abs; break;
                case "#US": _usOff = abs; break;
                case "#Blob": _blobOff = abs; break;
                case "#GUID": _guidOff = abs; break;
                case "#~":
                case "#-":
                    _tablesOff = abs;
                    break;
            }
        }
        if (_tablesOff < 0) throw new InvalidDataException("no #~");

        ParseTables();
    }

    private void ParseTables()
    {
        int p = _tablesOff + 4 + 1 + 1;
        byte heaps = _meta[p]; p += 1;
        p += 1;
        ulong valid = 0; for (int i = 7; i >= 0; i--) valid = (valid << 8) | _meta[p + i]; p += 8;
        p += 8;

        _heapS = (heaps & 1) != 0;
        _heapG = (heaps & 2) != 0;
        _heapB = (heaps & 4) != 0;

        for (int t = 0; t < 64; t++) if ((valid >> t & 1) != 0) { _rowCount[t] = U32(p); p += 4; }

        long cur = p;
        for (int t = 0; t < 64; t++)
        {
            _tableOff[t] = cur;
            if ((valid >> t & 1) != 0) cur += RowSize(t) * _rowCount[t];
        }

        ParseTypeDefs();
    }

    private int SSize => _heapS ? 4 : 2;
    private int GSize => _heapG ? 4 : 2;
    private int BSize => _heapB ? 4 : 2;
    private int TSize(int table) => _rowCount[table] > 0xFFFF ? 4 : 2;

    private int CodedSize(int bits, params int[] tables)
    {
        uint max = 0;
        foreach (var t in tables) max = Math.Max(max, _rowCount[Math.Min(t, 63)]);
        return max < (1u << (16 - bits)) ? 2 : 4;
    }

    private int RowSize(int t) => t switch
    {
        0 => 2 + SSize + GSize * 3,
        1 => CodedSize(2, 0, 38, 35, 1) + SSize * 2,
        2 => 4 + SSize * 2 + CodedSize(2, 2, 1, 27) + TSize(4) + TSize(6),
        3 => TSize(4),
        4 => 2 + SSize + BSize,
        5 => TSize(6),
        6 => 4 + 2 + 2 + SSize + BSize + TSize(8),
        7 => TSize(8),
        8 => 2 + 2 + SSize,
        9 => TSize(2) + CodedSize(2, 2, 1, 27),
        10 => CodedSize(3, 2, 1, 38, 6, 27) + SSize + BSize,
        11 => 1 + 1 + CodedSize(2, 4, 8, 23) + BSize,
        12 => CodedSize(5, 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 38, 27, 32, 35, 38, 39, 40, 42, 44, 43)
                + CodedSize(3, 0xFFFF, 0xFFFF, 6, 10, 0xFFFF) + BSize,
        13 => CodedSize(1, 4, 8) + BSize,
        14 => 2 + CodedSize(2, 2, 6, 32),
        15 => 2 + 4 + TSize(2),
        16 => 4 + TSize(4),
        17 => BSize,
        18 => TSize(2) + TSize(20),
        19 => TSize(20),
        20 => 2 + SSize + CodedSize(2, 2, 1, 27),
        21 => TSize(2) + TSize(23),
        22 => TSize(23),
        23 => 2 + SSize + BSize,
        24 => 2 + TSize(6) + CodedSize(1, 20, 23),
        25 => TSize(2) + CodedSize(1, 6, 10) + CodedSize(1, 6, 10),
        26 => SSize,
        27 => BSize,
        28 => 2 + CodedSize(1, 4, 6) + SSize + TSize(26),
        29 => 4 + TSize(4),
        30 => 4 + 4,
        31 => 4,
        32 => 4 + 8 + 4 + BSize + SSize + SSize + BSize,
        33 => 4,
        34 => 12,
        35 => 8 + 4 + BSize + SSize + SSize + BSize,
        36 => 4 + TSize(35),
        37 => 12 + TSize(35),
        38 => 4 + SSize + BSize,
        39 => 4 + 4 + SSize * 2 + CodedSize(2, 38, 35, 27),
        40 => 4 + 4 + SSize + CodedSize(2, 38, 35, 27) + BSize,
        41 => TSize(2) + TSize(2),
        42 => 2 + 2 + CodedSize(1, 2, 6) + SSize,
        43 => CodedSize(1, 6, 10) + BSize,
        44 => TSize(42) + CodedSize(2, 2, 1, 27),
        _ => 0
    };

    private uint U32(int off) => (uint)(_meta[off] | (_meta[off + 1] << 8) | (_meta[off + 2] << 16) | (_meta[off + 3] << 24));
    private ushort U16(int off) => (ushort)(_meta[off] | (_meta[off + 1] << 8));

    private sealed class Cursor
    {
        public byte[] Buf; public int Pos;
        public Cursor(byte[] b, int p) { Buf = b; Pos = p; }
        public uint U32() { uint v = (uint)(Buf[Pos] | (Buf[Pos + 1] << 8) | (Buf[Pos + 2] << 16) | (Buf[Pos + 3] << 24)); Pos += 4; return v; }
        public ushort U16() { ushort v = (ushort)(Buf[Pos] | (Buf[Pos + 1] << 8)); Pos += 2; return v; }
        public byte U8() { return Buf[Pos++]; }
        public uint Idx(int size) => size == 4 ? U32() : U16();
        public uint Compressed()
        {
            byte b0 = Buf[Pos];
            if ((b0 & 0x80) == 0) { Pos++; return b0; }
            if ((b0 & 0xC0) == 0x80) { uint v = (uint)(((b0 & 0x3F) << 8) | Buf[Pos + 1]); Pos += 2; return v; }
            uint v4 = (uint)(((b0 & 0x1F) << 24) | (Buf[Pos + 1] << 16) | (Buf[Pos + 2] << 8) | Buf[Pos + 3]); Pos += 4; return v4;
        }
    }

    public string? GetString(uint idx)
    {
        if (_stringsOff < 0 || idx == 0) return null;
        int abs = _stringsOff + (int)idx; // string heap index = byte offset
        if (abs >= _meta.Length) return null;
        int end = Array.IndexOf(_meta, (byte)0, abs);
        if (end < 0) end = Math.Min(abs + 256, _meta.Length);
        return System.Text.Encoding.UTF8.GetString(_meta, abs, end - abs);
    }

    public byte[]? GetBlob(uint idx)
    {
        if (_blobOff < 0 || idx == 0 || _blobOff + (int)idx >= _meta.Length) return null;
        var c = new Cursor(_meta, _blobOff + (int)idx);
        uint len = c.Compressed();
        if (c.Pos + (int)len > _meta.Length) return null;
        var dst = new byte[len];
        Array.Copy(_meta, c.Pos, dst, 0, len);
        return dst;
    }

    public List<PVarDecl>? ParseLocalsFor(long bodyOff) => ParseLocals(bodyOff);

    // ------------------------------------------------------------ token lookup

    private Dictionary<uint, CliMethod>? _methodByToken;

    public CliMethod? MethodByToken(uint token)
    {
        if ((token >> 24) != 0x06) return null;
        _methodByToken ??= BuildMethodIndex();
        return _methodByToken.TryGetValue(token, out var m) ? m : null;
    }

    private Dictionary<uint, CliMethod> BuildMethodIndex()
    {
        var d = new Dictionary<uint, CliMethod>();
        foreach (var t in Types)
            foreach (var m in t.Methods)
                d[m.Token] = m;
        return d;
    }

    public string? NameOfToken(uint token)
    {
        try
        {
            uint table = token >> 24, rid = token & 0xFFFFFF;
            switch (table)
            {
                case 0x06: // MethodDef
                    return MethodByToken(token)?.Name;
                case 0x0A: // MemberRef: parent coded, name, sig
                {
                    if (rid == 0 || (int)rid > (int)_rowCount[10]) return null;
                    var c = new Cursor(_meta, (int)_tableOff[10] + (int)(rid - 1) * RowSize(10));
                    c.Idx(CodedSize(3, 2, 1, 38, 6, 27));
                    return GetString(c.Idx(SSize));
                }
                case 0x04: // Field: flags u16, name, sig
                {
                    if (rid == 0 || (int)rid > (int)_rowCount[4]) return null;
                    var c = new Cursor(_meta, (int)_tableOff[4] + (int)(rid - 1) * RowSize(4));
                    c.U16();
                    return GetString(c.Idx(SSize));
                }
                case 0x2B: // MethodSpec -> underlying method
                {
                    if (rid == 0 || (int)rid > (int)_rowCount[43]) return null;
                    var c = new Cursor(_meta, (int)_tableOff[43] + (int)(rid - 1) * RowSize(43));
                    uint mdr = c.Idx(CodedSize(1, 6, 10));
                    uint tag = mdr & 1;
                    uint inner = mdr >> 1;
                    return tag == 0 ? NameOfToken(0x06000000 | inner) : NameOfToken(0x0A000000 | inner);
                }
                default:
                    return null;
            }
        }
        catch { return null; }
    }

    /// <summary>(paramCount, returnsValue) for a call token.</summary>
    public (int Argc, bool HasRet)? SigOfToken(uint token)
    {
        var m = MethodByToken(token);
        if (m != null) return (m.Params.Count, m.ReturnType.Kind != PTypeKind.Void);
        try
        {
            uint table = token >> 24, rid = token & 0xFFFFFF;
            int blobIdxColOff;
            byte[]? sig;
            if (table == 0x0A)
            {
                if (rid == 0 || (int)rid > (int)_rowCount[10]) return null;
                var c = new Cursor(_meta, (int)_tableOff[10] + (int)(rid - 1) * RowSize(10));
                c.Idx(CodedSize(3, 2, 1, 38, 6, 27));
                c.Idx(SSize);
                sig = GetBlob(c.Idx(BSize));
            }
            else if (table == 0x2B)
            {
                if (rid == 0 || (int)rid > (int)_rowCount[43]) return null;
                var c = new Cursor(_meta, (int)_tableOff[43] + (int)(rid - 1) * RowSize(43));
                uint mdr = c.Idx(CodedSize(1, 6, 10));
                uint inner = mdr >> 1;
                return SigOfToken((mdr & 1) == 0 ? 0x06000000 | inner : 0x0A000000 | inner);
            }
            else if (table == 0x2B + 1 || table == 0x00)
            {
                return null;
            }
            else return null;

            if (sig == null || sig.Length < 2) return null;
            var sc = new Cursor(sig, 0);
            sc.U8();
            uint count = sc.Compressed();
            var ret = ParseType(sc);
            return ((int)count, ret.Kind != PTypeKind.Void);
        }
        catch { return null; }
    }

    public string? GetUserString(uint token)
    {
        uint idx = token & 0xFFFFFF;
        if (_usOff < 0 || idx == 0 || _usOff + (int)idx >= _meta.Length) return null;
        var c = new Cursor(_meta, _usOff + (int)idx);
        uint len = c.Compressed();
        if (len == 0 || c.Pos + (int)len > _meta.Length) return null;
        int chars = (int)len / 2;
        return System.Text.Encoding.Unicode.GetString(_meta, c.Pos, chars * 2);
    }

    private uint RowIdx(Cursor c, int table) => c.Idx(TSize(table));

    public static Action<string>? Trace;

    private void ParseTypeDefs()
    {
        Trace?.Invoke($"typedefs rowCount={_rowCount[2]} methods={_rowCount[6]} tablesOff=0x{_tablesOff:X} strings=0x{_stringsOff:X} blob=0x{_blobOff:X} heapS={_heapS}");
        int nTypes = (int)_rowCount[2];
        int nMethods = (int)_rowCount[6];
        int off2 = (int)_tableOff[2], rs2 = RowSize(2);
        int off6 = (int)_tableOff[6], rs6 = RowSize(6);
        int off8 = (int)_tableOff[8], rs8 = RowSize(8);

        for (uint t = 0; t < nTypes; t++)
        {
            var c = new Cursor(_meta, off2 + (int)t * rs2);
            uint flags = c.U32();
            uint nameIdx = c.Idx(SSize);
            uint nsIdx = c.Idx(SSize);
            c.Idx(CodedSize(2, 2, 1, 27)); // extends
            RowIdx(c, 4);                  // fieldList
            uint methodList = RowIdx(c, 6);

            var type = new CliType { Rid = t + 1, Flags = flags, Name = GetString(nameIdx) ?? "", Namespace = GetString(nsIdx) ?? "" };
            if (string.IsNullOrEmpty(type.Name)) continue;

            uint mEnd = t + 1 < (uint)nTypes ? MethodListAt(t + 1) : (uint)nMethods + 1;
            for (uint m = methodList; m < mEnd && m >= 1 && m <= (uint)nMethods; m++)
            {
                var mc = new Cursor(_meta, off6 + (int)(m - 1) * rs6);
                uint rva = mc.U32();
                mc.U16(); // implFlags
                ushort mflags = mc.U16();
                uint mNameIdx = mc.Idx(SSize);
                uint sigIdx = mc.Idx(BSize);
                uint paramList = RowIdx(mc, 8);

                var method = new CliMethod
                {
                    Rid = m,
                    Name = GetString(mNameIdx) ?? $"method_{m}",
                    Rva = rva,
                    Flags = mflags,
                    Token = 0x06000000 | m,
                    IsStatic = (mflags & 0x0010) != 0,
                    Owner = type
                };

                var sig = GetBlob(sigIdx);
                if (sig != null) ParseMethodSig(sig, method);

                uint pEnd = m + 1 <= (uint)nMethods ? ParamListAt(m + 1) : (uint)_rowCount[8] + 1;
                if (pEnd <= paramList) pEnd = paramList;
                for (uint pr = paramList; pr < pEnd && pr >= 1 && pr <= (uint)_rowCount[8]; pr++)
                {
                    var pc = new Cursor(_meta, off8 + (int)(pr - 1) * rs8);
                    pc.U16(); pc.U16();
                    var pn = GetString(pc.Idx(SSize)) ?? $"arg{pr - paramList}";
                    int idx = (int)(pr - paramList);
                    if (idx < method.Params.Count && !string.IsNullOrWhiteSpace(pn)) method.Params[idx].Name = pn;
                }

                if (rva != 0 && Pe.TryRvaToFileOffset(rva, out long bodyOff))
                {
                    method.FileOffset = (ulong)bodyOff;
                    method.Locals = ParseLocals(bodyOff);
                }
                type.Methods.Add(method);
            }

            Types.Add(type);
        }
    }

    private uint MethodListAt(uint typeIdx)
    {
        int off2 = (int)_tableOff[2];
        int rs2 = RowSize(2);
        var c = new Cursor(_meta, off2 + (int)typeIdx * rs2);
        c.U32(); c.Idx(SSize); c.Idx(SSize); c.Idx(CodedSize(2, 2, 1, 27)); RowIdx(c, 4);
        return RowIdx(c, 6);
    }

    private uint ParamListAt(uint methodRid)
    {
        int off6 = (int)_tableOff[6];
        int rs6 = RowSize(6);
        var c = new Cursor(_meta, off6 + (int)(methodRid - 1) * rs6);
        c.U32(); c.U16(); c.U16(); c.Idx(SSize); c.Idx(BSize);
        return RowIdx(c, 8);
    }

    private static PType FromElementType(byte e)
    {
        return e switch
        {
            0x01 or 0x18 => PType.Void,
            0x02 => PType.Bool,
            0x03 or 0x04 => PType.I8,
            0x05 => PType.U8,
            0x06 => PType.I16,
            0x07 => PType.U16,
            0x08 => PType.I32,
            0x09 => PType.U32,
            0x0A => PType.I64,
            0x0B => PType.U64,
            0x0C => PType.F32,
            0x0D => PType.F64,
            0x0E => PType.Str,
            _ => PType.Unknown
        };
    }

    private PType ParseType(Cursor c)
    {
        byte e = c.U8();
        switch (e)
        {
            case 0x0F: // PTR
                var inner = ParseType(c);
                return PType.PointerTo(inner);
            case 0x10: // BYREF
            case 0x45:
                ParseType(c);
                return PType.Unknown;
            case 0x1D: // SZARRAY
                ParseType(c);
                return PType.Unknown;
            case 0x11: // VALUETYPE
            case 0x12: // CLASS
                c.Compressed();
                return PType.Unknown;
            case 0x13: // VAR
            case 0x1E: // MVAR
                c.Compressed();
                return PType.Unknown;
            case 0x14: // ARRAY
                ParseType(c);
                uint rank = c.Compressed();
                uint nsz = c.Compressed();
                for (uint i = 0; i < nsz; i++) c.Compressed();
                uint nlo = c.Compressed();
                for (uint i = 0; i < nlo; i++) c.Compressed();
                return PType.Unknown;
            case 0x15: // GENERICINST
                c.U8();
                c.Compressed();
                uint argc = c.Compressed();
                for (uint i = 0; i < argc; i++) ParseType(c);
                return PType.Unknown;
            case 0x1F:
            case 0x20:
                c.Compressed();
                return ParseType(c);
            default:
                return FromElementType(e);
        }
    }

    private void ParseMethodSig(byte[] sig, CliMethod method)
    {
        try
        {
            var c = new Cursor(sig, 0);
            byte conv = c.U8();
            bool generic = (conv & 0x10) != 0;
            if (generic) c.Compressed();
            uint count = c.Compressed();
            method.ReturnType = ParseType(c);
            for (uint i = 0; i < count; i++)
            {
                var t = ParseType(c);
                method.Params.Add(new PParam($"arg{i}", t));
            }
        }
        catch { }
    }

    private List<PVarDecl>? ParseLocals(long bodyOff)
    {
        try
        {
            byte h0 = Pe.ReadBytes(bodyOff, 1).FirstOrDefault();
            if ((h0 & 3) != 0) return null; // tiny header: no locals
            var b = Pe.ReadBytes(bodyOff, 12);
            if (b.Length < 12) return null;
            uint sigTok = (uint)(b[8] | (b[9] << 8) | (b[10] << 16) | (b[11] << 24));
            if ((sigTok >> 24) != 0x11) return null;
            var sig = GetBlob(sigTok & 0xFFFFFF);
            if (sig == null) return null;

            var c = new Cursor(sig, 0);
            c.U8();
            uint count = c.Compressed();
            var list = new List<PVarDecl>();
            for (uint i = 0; i < count; i++)
            {
                var t = ParseType(c);
                list.Add(new PVarDecl($"loc_{i}", t));
            }
            return list;
        }
        catch { return null; }
    }
}
