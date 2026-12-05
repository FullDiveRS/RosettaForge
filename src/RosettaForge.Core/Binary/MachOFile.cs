namespace RosettaForge.Core.Binary;

public sealed class MachOFile : BinaryFile
{
    public uint CpuType;
    public bool Is64;

    protected override void Parse()
    {
        uint magic = U32(0);
        Is64 = magic == 0xFEEDFACF;
        Format = Is64 ? BinaryFormat.MachO64 : BinaryFormat.MachO32;
        CpuType = U32(4);
        Arch = CpuType switch
        {
            0x0100000C => CpuArch.Arm64,
            0x01000007 => CpuArch.X64,
            0x00000007 => CpuArch.X86,
            _ => CpuArch.Unknown
        };

        uint ncmds = U32(16);
        long cmdOff = Is64 ? 32 : 28;
        long symtabOff = 0;

        for (uint c = 0; c < ncmds && c < 1024; c++)
        {
            uint cmd = U32(cmdOff);
            uint cmdsize = U32(cmdOff + 4);
            if (cmdsize == 0) break;

            if ((Is64 && cmd == 0x19) || (!Is64 && cmd == 0x1))
            {
                long segBase = cmdOff + 8;
                string segName = Ascii(segBase, 16);
                uint nsects;
                if (Is64)
                {
                    nsects = U32(segBase + 64);
                    for (uint s = 0; s < nsects; s++)
                    {
                        long so = segBase + 72 + s * 80;
                        var sec = new SectionInfo
                        {
                            Name = Ascii(so, 16),
                            Rva = U64(so + 32),
                            Va = U64(so + 32),
                            RawSize = U64(so + 40),
                            VirtualSize = U64(so + 40),
                            FileOffset = U32(so + 48),
                            Executable = Ascii(so + 16, 16).Contains("__TEXT")
                        };
                        if (sec.RawSize > 0) Sections.Add(sec);
                    }
                }
                else
                {
                    nsects = U32(segBase + 36);
                    for (uint s = 0; s < nsects; s++)
                    {
                        long so = segBase + 40 + s * 68;
                        var sec = new SectionInfo
                        {
                            Name = Ascii(so, 16),
                            Rva = U32(so + 32),
                            Va = U32(so + 32),
                            RawSize = U32(so + 40),
                            VirtualSize = U32(so + 40),
                            FileOffset = U32(so + 44),
                            Executable = Ascii(so + 16, 16).Contains("__TEXT")
                        };
                        if (sec.RawSize > 0) Sections.Add(sec);
                    }
                }
            }
            else if (cmd == 0x2) symtabOff = cmdOff;
            else if (cmd == 0x80000028) EntryPoint = Is64 ? U64(cmdOff + 8) : U32(cmdOff + 8);
            cmdOff += cmdsize;
        }

        if (EntryPoint == 0)
        {
            long co = Is64 ? 32 : 28;
            for (uint c = 0; c < ncmds && c < 1024; c++)
            {
                uint cmd = U32(co);
                uint cmdsize = U32(co + 4);
                if (cmdsize == 0) break;
                if (cmd == 0x5)
                {
                    if (CpuType == 0x01000007) EntryPoint = U32(co + 8 + 4 + 40);
                    else if (CpuType == 0x0100000C) EntryPoint = U64(co + 8 + 4 + 4 + 16 * 8);
                }
                co += cmdsize;
            }
        }

        if (symtabOff != 0)
        {
            uint symoff = U32(symtabOff + 8);
            uint nsyms = U32(symtabOff + 12);
            uint stroff = U32(symtabOff + 16);
            uint strsize = U32(symtabOff + 20);
            var strData = ReadBytes(stroff, (int)Math.Min(strsize, 1 << 20));
            int entsize = Is64 ? 16 : 12;
            for (uint k = 0; k < nsyms && k < 100000; k++)
            {
                long o = symoff + k * entsize;
                uint strx = U32(o);
                byte type = ReadBytes(o + 4, 1).FirstOrDefault();
                ulong value = Is64 ? U64(o + 8) : U32(o + 4);
                if (value == 0 || (type & 0x0E) != 0x0E) continue;
                int end = strx < (uint)strData.Length ? Array.IndexOf(strData, (byte)0, (int)strx) : -1;
                var nm = end < 0 ? "" : System.Text.Encoding.ASCII.GetString(strData, (int)strx, end - (int)strx);
                if (string.IsNullOrEmpty(nm)) continue;
                Functions.Add(new SymbolInfo { Name = nm, Address = value, Kind = SymbolKind.Symbol });
            }
            Functions.Sort((a, b) => a.Address.CompareTo(b.Address));
        }
    }
}
