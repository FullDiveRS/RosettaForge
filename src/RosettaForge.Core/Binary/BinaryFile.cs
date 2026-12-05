namespace RosettaForge.Core.Binary;

public enum BinaryFormat { Unknown, Pe32, Pe32Plus, Elf32, Elf64, MachO32, MachO64, Raw }
public enum CpuArch { Unknown, X86, X64, Arm64, Il }

public sealed class SectionInfo
{
    public string Name = "";
    public ulong Rva;
    public ulong Va;
    public long FileOffset;
    public ulong RawSize;
    public ulong VirtualSize;
    public bool Executable;
    public double Entropy;
}

public enum SymbolKind { Function, Export, Symbol, IlMethod }

public sealed class SymbolInfo
{
    public string Name = "";
    public ulong Address;
    public ulong Size;
    public SymbolKind Kind;
}

/// <summary>Base type for every parsed binary. Owns the file stream and VA<->file mapping.</summary>
public abstract class BinaryFile : IDisposable
{
    private FileStream? _fs;
    private byte[]? _cache;

    public string FilePath = "";
    public long FileLength;
    public BinaryFormat Format;
    public CpuArch Arch;
    public bool IsManaged;
    public ulong ImageBase;
    public ulong EntryPoint;
    public List<SectionInfo> Sections = new();
    public List<SymbolInfo> Functions = new();
    public List<string> Notes = new();
    public object? Meta;

    public string ArchitectureName => Arch switch
    {
        CpuArch.X86 => "x86",
        CpuArch.X64 => "x64",
        CpuArch.Arm64 => "ARM64",
        CpuArch.Il => "CIL (managed)",
        _ => "unknown"
    };

    public string FormatName => Format switch
    {
        BinaryFormat.Pe32 => "PE32 (32-bit)",
        BinaryFormat.Pe32Plus => "PE32+ (64-bit)",
        BinaryFormat.Elf32 => "ELF32",
        BinaryFormat.Elf64 => "ELF64",
        BinaryFormat.MachO32 => "Mach-O 32",
        BinaryFormat.MachO64 => "Mach-O 64",
        BinaryFormat.Raw => "Raw / unknown",
        _ => "unknown"
    };

    public static BinaryFile Load(string path)
    {
        var bf = Create(path);
        bf.Parse();
        return bf;
    }

    private static BinaryFile Create(string path)
    {
        var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        var head = new byte[4];
        int n = ReadUpTo(fs, head, 4);
        fs.Position = 0;

        BinaryFile bf;
        if (n >= 2 && head[0] == 'M' && head[1] == 'Z') bf = new PeFile();
        else if (n >= 4 && head[0] == 0x7F && head[1] == (byte)'E' && head[2] == (byte)'L' && head[3] == (byte)'F') bf = new ElfFile();
        else if (n >= 4 && (head[0] == 0xCE || head[0] == 0xCF) && head[1] == 0xFA && head[2] == 0xED && head[3] == 0xFE) bf = new MachOFile();
        else bf = new RawFile();

        bf._fs = fs;
        bf.FilePath = path;
        bf.FileLength = fs.Length;
        if (fs.Length <= 384L * 1024 * 1024)
        {
            var buf = new byte[fs.Length];
            fs.Position = 0;
            ReadUpTo(fs, buf, buf.Length);
            bf._cache = buf;
        }
        return bf;
    }

    private static int ReadUpTo(Stream s, byte[] buf, int count)
    {
        int total = 0;
        while (total < count)
        {
            int r = s.Read(buf, total, count - total);
            if (r <= 0) break;
            total += r;
        }
        return total;
    }

    protected abstract void Parse();

    public byte[] ReadBytes(long offset, int length)
    {
        if (offset < 0 || length <= 0) return Array.Empty<byte>();
        if (_cache != null)
        {
            if (offset >= _cache.Length) return Array.Empty<byte>();
            int len = (int)Math.Min(length, _cache.Length - offset);
            var dst = new byte[len];
            Array.Copy(_cache, offset, dst, 0, len);
            return dst;
        }
        lock (_fs!)
        {
            if (offset >= FileLength) return Array.Empty<byte>();
            int len = (int)Math.Min(length, FileLength - offset);
            var dst = new byte[len];
            _fs!.Position = offset;
            ReadUpTo(_fs, dst, len);
            return dst;
        }
    }

    /// <summary>Page read for the hex viewer: exactly [offset, offset+len), zero-padded at EOF.</summary>
    public byte[] ReadPage(long offset, int len)
    {
        var data = ReadBytes(offset, len);
        if (data.Length == len) return data;
        var full = new byte[len];
        Array.Copy(data, full, data.Length);
        return full;
    }

    public ushort U16(long off) { var b = ReadBytes(off, 2); return b.Length < 2 ? (ushort)0 : (ushort)(b[0] | (b[1] << 8)); }
    public uint U32(long off) { var b = ReadBytes(off, 4); return b.Length < 4 ? 0u : (uint)(b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)); }
    public ulong U64(long off) { var b = ReadBytes(off, 8); if (b.Length < 8) return 0; ulong v = 0; for (int i = 7; i >= 0; i--) v = (v << 8) | b[i]; return v; }

    public string Ascii(long off, int max)
    {
        var b = ReadBytes(off, max);
        int end = Array.IndexOf(b, (byte)0);
        if (end < 0) end = b.Length;
        return System.Text.Encoding.ASCII.GetString(b, 0, end);
    }

    public bool TryRvaToFileOffset(ulong rva, out long fileOffset)
    {
        fileOffset = 0;
        foreach (var s in Sections)
        {
            if (s.RawSize == 0) continue; // no file backing (BSS)
            ulong span = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.Rva && rva < s.Rva + span)
            {
                long delta = (long)(rva - s.Rva);
                if (delta >= (long)s.RawSize) return false; // virtual tail
                fileOffset = s.FileOffset + delta;
                return fileOffset < FileLength;
            }
        }
        return false;
    }

    /// <summary>VA = RVA + ImageBase (PE only; ELF/Mach-O use Va == Rva).</summary>
    public bool TryVaToFileOffset(ulong va, out long fileOffset)
    {
        ulong rva = Format is BinaryFormat.Pe32 or BinaryFormat.Pe32Plus ? va - ImageBase : va;
        return TryRvaToFileOffset(rva, out fileOffset);
    }

    public byte[] ReadVa(ulong va, int len)
    {
        if (!TryVaToFileOffset(va, out long off)) return Array.Empty<byte>();
        return ReadBytes(off, len);
    }

    public string? ReadCStringVa(ulong va, int max = 256)
    {
        if (!TryVaToFileOffset(va, out long off)) return null;
        var b = ReadBytes(off, max);
        int end = Array.IndexOf(b, (byte)0);
        if (end <= 0) return end == 0 ? "" : null;
        return System.Text.Encoding.ASCII.GetString(b, 0, end);
    }

    public SectionInfo? SectionOfRva(ulong rva)
    {
        foreach (var s in Sections)
        {
            ulong span = Math.Max(s.VirtualSize, s.RawSize);
            if (rva >= s.Rva && rva < s.Rva + span) return s;
        }
        return null;
    }

    public void AnalyzeSections()
    {
        foreach (var s in Sections)
        {
            if (s.RawSize == 0) { s.Entropy = 0; continue; }
            var data = ReadBytes(s.FileOffset, (int)Math.Min(s.RawSize, 1 << 20));
            s.Entropy = Re.ReTools.ShannonEntropy(data);
        }
    }

    public void Dispose() => _fs?.Dispose();
}

public sealed class RawFile : BinaryFile
{
    protected override void Parse()
    {
        Format = BinaryFormat.Raw;
        Arch = CpuArch.Unknown;
        Sections.Add(new SectionInfo { Name = "raw", Rva = 0, Va = 0, FileOffset = 0, RawSize = (ulong)FileLength, VirtualSize = (ulong)FileLength });
    }
}
