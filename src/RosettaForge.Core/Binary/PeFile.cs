using RosettaForge.Core.Meta;

namespace RosettaForge.Core.Binary;

/// <summary>PE32 / PE32+ parser. Also detects managed CLR assemblies and hooks up metadata.</summary>
public sealed class PeFile : BinaryFile
{
    public ushort Machine;
    public uint SectionAlignment, FileAlignment;
    public ushort NumberOfRvaAndSizes;
    public ulong ClrHeaderRva;
    public Dictionary<int, (ulong Rva, uint Size)> DataDirectories = new();
    public List<(string Dll, List<string> Funcs)> Imports = new();

    private long _optOff;
    private bool _plus;

    protected override void Parse()
    {
        uint peOff = U32(0x3C);
        if (U32(peOff) != 0x00004550) { Format = BinaryFormat.Raw; Notes.Add("MZ header but no PE signature"); return; }

        Machine = U16(peOff + 4);
        ushort numSections = U16(peOff + 6);
        ushort optSize = U16(peOff + 20);
        _optOff = peOff + 24;

        ushort magic = U16(_optOff);
        _plus = magic == 0x20B;
        Format = _plus ? BinaryFormat.Pe32Plus : BinaryFormat.Pe32;
        Arch = Machine switch
        {
            0x8664 => CpuArch.X64,
            0x14C => CpuArch.X86,
            0xAA64 => CpuArch.Arm64,
            _ => CpuArch.Unknown
        };

        SectionAlignment = U32(_optOff + 32);
        FileAlignment = U32(_optOff + 36);
        // PE32 keeps BaseOfData at +28, so ImageBase sits at +28 (PE32) vs +24 (PE32+)
        if (_plus) ImageBase = U64(_optOff + 24);
        else ImageBase = U32(_optOff + 28);
        EntryPoint = U32(_optOff + 16) + ImageBase;

        ushort ddOff;
        if (_plus) { ddOff = 112; NumberOfRvaAndSizes = U16(_optOff + 108); }
        else { ddOff = 96; NumberOfRvaAndSizes = U16(_optOff + 92); }

        for (int i = 0; i < NumberOfRvaAndSizes && i < 16; i++)
        {
            ulong rva = U32(_optOff + ddOff + i * 8);
            uint size = U32(_optOff + ddOff + i * 8 + 4);
            if (rva != 0 || size != 0) DataDirectories[i] = (rva, size);
        }

        long secTable = _optOff + optSize;
        for (int i = 0; i < numSections; i++)
        {
            long o = secTable + i * 40;
            var s = new SectionInfo
            {
                Name = Ascii(o, 8),
                VirtualSize = U32(o + 8),
                Rva = U32(o + 12),
                RawSize = U32(o + 16),
                FileOffset = U32(o + 20),
                Executable = (U32(o + 36) & 0x20000000) != 0
            };
            s.Va = s.Rva + ImageBase;
            Sections.Add(s);
        }

        if (DataDirectories.TryGetValue(14, out var clr) && clr.Size > 0)
        {
            IsManaged = true;
            Arch = CpuArch.Il;
            ClrHeaderRva = clr.Rva;
            EntryPoint = 0;
            var cli = CliImage.TryCreate(this);
            if (cli != null) Meta = cli;
            else Notes.Add("CLR directory present but metadata parsing failed");
        }

        ParseExports();
        ParseImports();
    }

    private void ParseExports()
    {
        if (!DataDirectories.TryGetValue(0, out var dir) || dir.Rva == 0) return;
        if (!TryRvaToFileOffset(dir.Rva, out long off)) return;

        uint ordinalBase = U32(off + 16);
        uint nFuncs = U32(off + 20);
        uint nNames = U32(off + 24);
        uint addrFuncs = U32(off + 28);
        uint addrNames = U32(off + 32);
        uint addrOrds = U32(off + 36);
        if (addrFuncs == 0 || nFuncs == 0 || nFuncs > 0x10000) return;

        if (!TryRvaToFileOffset(addrFuncs, out long funcsOff)) return;
        var funcRvas = new uint[nFuncs];
        for (uint i = 0; i < nFuncs; i++) funcRvas[i] = U32(funcsOff + i * 4);

        var nameByOrdinal = new Dictionary<uint, string>();
        if (addrNames != 0 && addrOrds != 0 && nNames > 0 && nNames <= 0x10000 &&
            TryRvaToFileOffset(addrNames, out long namesOff) && TryRvaToFileOffset(addrOrds, out long ordsOff))
        {
            for (uint i = 0; i < nNames; i++)
            {
                uint nameRva = U32(namesOff + i * 4);
                ushort ord = U16(ordsOff + i * 2);
                var nm = ReadCStringVa(nameRva + ImageBase);
                if (!string.IsNullOrEmpty(nm)) nameByOrdinal[ord] = nm!;
            }
        }

        for (uint i = 0; i < nFuncs; i++)
        {
            uint rva = funcRvas[i];
            if (rva == 0) continue;
            nameByOrdinal.TryGetValue(i, out var nm);
            if (string.IsNullOrEmpty(nm)) nm = $"ordinal_{ordinalBase + i}";
            var sym = new SymbolInfo { Name = nm, Address = rva + ImageBase, Kind = SymbolKind.Export };
            if (i + 1 < nFuncs && funcRvas[i + 1] > rva) sym.Size = funcRvas[i + 1] - rva;
            Functions.Add(sym);
        }
        Notes.Add($"exports: {Functions.Count}");
    }

    private void ParseImports()
    {
        if (!DataDirectories.TryGetValue(1, out var dir) || dir.Rva == 0) return;
        for (long i = 0; i < 4096; i++)
        {
            if (!TryRvaToFileOffset(dir.Rva + (ulong)(i * 20), out long off)) break;
            uint nameRva = U32(off + 12);
            if (nameRva == 0) break;
            var dll = ReadCStringVa(nameRva + ImageBase) ?? "?";
            var list = new List<string>();
            uint lookupRva = U32(off);
            if (lookupRva == 0) lookupRva = U32(off + 16);
            if (TryRvaToFileOffset(lookupRva, out long lt))
            {
                for (int k = 0; k < 8192; k++)
                {
                    ulong e = _plus ? U64(lt + k * 8) : U32(lt + k * 4);
                    if (e == 0) break;
                    if ((e & (_plus ? 0x8000000000000000UL : 0x80000000UL)) != 0) list.Add($"ord_{e & 0xFFFF}");
                    else list.Add(ReadCStringVa((e & 0x7FFFFFFFUL) + ImageBase) ?? "?");
                }
            }
            Imports.Add((dll, list));
        }
    }
}
