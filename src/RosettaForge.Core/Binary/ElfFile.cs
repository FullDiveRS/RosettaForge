namespace RosettaForge.Core.Binary;

public sealed class ElfFile : BinaryFile
{
    public ushort EType, EMachine;

    protected override void Parse()
    {
        var id = ReadBytes(0, 16);
        if (id.Length < 16 || id[0] != 0x7F) { Format = BinaryFormat.Raw; return; }
        bool is64 = id[4] == 2;
        Format = is64 ? BinaryFormat.Elf64 : BinaryFormat.Elf32;
        EType = U16(16);
        EMachine = U16(18);
        Arch = EMachine switch { 0x3E => CpuArch.X64, 0x03 => CpuArch.X86, 0xB7 => CpuArch.Arm64, _ => CpuArch.Unknown };
        ImageBase = 0;

        if (is64)
        {
            EntryPoint = U64(24);
            ulong shoff = U64(40);
            ushort shentsize = U16(58), shnum = U16(60), shstrndx = U16(62);
            if (shnum == 0 || shnum > 4096) return;
            var shdrs = new long[shnum];
            for (int i = 0; i < shnum; i++) shdrs[i] = (long)shoff + i * shentsize;

            Dictionary<int, string> names = new();
            if (shstrndx < shnum)
            {
                long strOff = (long)U64(shdrs[shstrndx] + 24);
                ulong strSize = U64(shdrs[shstrndx] + 32);
                var strData = ReadBytes(strOff, (int)Math.Min(strSize, 1 << 20));
                for (int i = 0; i < shnum; i++)
                {
                    uint nameIdx = U32(shdrs[i]);
                    int end = nameIdx < (uint)strData.Length ? Array.IndexOf(strData, (byte)0, (int)nameIdx) : -1;
                    names[i] = end < 0 ? "" : System.Text.Encoding.ASCII.GetString(strData, (int)nameIdx, end - (int)nameIdx);
                }
            }

            for (int i = 0; i < shnum; i++)
            {
                long h = shdrs[i];
                if (h <= 0) continue;
                var s = new SectionInfo
                {
                    Name = names.GetValueOrDefault(i, "?"),
                    Rva = U64(h + 16),
                    FileOffset = (long)U64(h + 24),
                    RawSize = U64(h + 32),
                    VirtualSize = U64(h + 32),
                    Executable = (U32(h + 8) & 0x4) != 0
                };
                s.Va = s.Rva;
                if (s.RawSize > 0 || s.Rva > 0) Sections.Add(s);
            }

            for (int i = 0; i < shnum; i++)
            {
                long h = shdrs[i];
                if (h <= 0) continue;
                uint type = U32(h + 4);
                if (type != 2 && type != 11) continue;
                int link = (int)U32(h + 40);
                long strOff = 0; ulong strSize = 0;
                if (link > 0 && link < shnum) { strOff = (long)U64(shdrs[link] + 24); strSize = U64(shdrs[link] + 32); }
                long symOff = (long)U64(h + 24);
                ulong symSize = U64(h + 32);
                int count = (int)(symSize / 24);
                var strData = ReadBytes(strOff, (int)Math.Min(strSize, 1 << 20));
                for (int k = 0; k < count; k++)
                {
                    long o = symOff + k * 24;
                    uint nameIdx = U32(o);
                    ulong value = U64(o + 8);
                    ulong size = U64(o + 16);
                    byte info = ReadBytes(o + 4, 1).FirstOrDefault(); // Elf64_Sym.st_info @ +4
                    if (value == 0 || (info & 0xF) != 2) continue;
                    int end = nameIdx < (uint)strData.Length ? Array.IndexOf(strData, (byte)0, (int)nameIdx) : -1;
                    var nm = end < 0 ? "" : System.Text.Encoding.ASCII.GetString(strData, (int)nameIdx, end - (int)nameIdx);
                    if (string.IsNullOrEmpty(nm)) continue;
                    Functions.Add(new SymbolInfo { Name = nm, Address = value, Size = size, Kind = SymbolKind.Symbol });
                }
            }
        }
        else
        {
            EntryPoint = U32(24);
            uint shoff = U32(32);
            ushort shentsize = U16(46), shnum = U16(48), shstrndx = U16(50);
            if (shnum == 0 || shnum > 4096) return;
            var shdrs = new long[shnum];
            for (int i = 0; i < shnum; i++) shdrs[i] = shoff + i * shentsize;

            Dictionary<int, string> names = new();
            if (shstrndx < shnum)
            {
                long strOff = U32(shdrs[shstrndx] + 16);
                uint strSize = U32(shdrs[shstrndx] + 20);
                var strData = ReadBytes(strOff, (int)Math.Min(strSize, 1 << 20));
                for (int i = 0; i < shnum; i++)
                {
                    uint nameIdx = U32(shdrs[i]);
                    int end = nameIdx < (uint)strData.Length ? Array.IndexOf(strData, (byte)0, (int)nameIdx) : -1;
                    names[i] = end < 0 ? "" : System.Text.Encoding.ASCII.GetString(strData, (int)nameIdx, end - (int)nameIdx);
                }
            }

            for (int i = 0; i < shnum; i++)
            {
                long h = shdrs[i];
                if (h <= 0) continue;
                var s = new SectionInfo
                {
                    Name = names.GetValueOrDefault(i, "?"),
                    Rva = U32(h + 12),
                    FileOffset = U32(h + 16),
                    RawSize = U32(h + 20),
                    VirtualSize = U32(h + 20),
                    Executable = (U32(h + 4) & 0x4) != 0
                };
                s.Va = s.Rva;
                if (s.RawSize > 0 || s.Rva > 0) Sections.Add(s);
            }

            for (int i = 0; i < shnum; i++)
            {
                long h = shdrs[i];
                if (h <= 0) continue;
                uint type = U32(h + 4);
                if (type != 2 && type != 11) continue;
                int link = (int)U32(h + 24);
                long strOff = 0; uint strSize = 0;
                if (link > 0 && link < shnum) { strOff = U32(shdrs[link] + 16); strSize = U32(shdrs[link] + 20); }
                long symOff = U32(h + 16);
                uint symSize = U32(h + 20);
                int count = (int)(symSize / 16);
                var strData = ReadBytes(strOff, (int)Math.Min(strSize, 1 << 20));
                for (int k = 0; k < count; k++)
                {
                    long o = symOff + k * 16;
                    uint nameIdx = U32(o);
                    uint value = U32(o + 4);
                    uint size = U32(o + 8);
                    byte info = ReadBytes(o + 12, 1).FirstOrDefault();
                    if (value == 0 || (info & 0xF) != 2) continue;
                    int end = nameIdx < (uint)strData.Length ? Array.IndexOf(strData, (byte)0, (int)nameIdx) : -1;
                    var nm = end < 0 ? "" : System.Text.Encoding.ASCII.GetString(strData, (int)nameIdx, end - (int)nameIdx);
                    if (string.IsNullOrEmpty(nm)) continue;
                    Functions.Add(new SymbolInfo { Name = nm, Address = value, Size = size, Kind = SymbolKind.Symbol });
                }
            }
        }

        Functions.Sort((a, b) => a.Address.CompareTo(b.Address));
    }
}
