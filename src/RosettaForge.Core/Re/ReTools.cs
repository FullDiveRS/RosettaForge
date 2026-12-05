using System.Text;
using RosettaForge.Core.Binary;
using RosettaForge.Core.Disasm;

namespace RosettaForge.Core.Re;

public static class ReTools
{
    public static double ShannonEntropy(byte[] data)
    {
        if (data.Length == 0) return 0;
        Span<int> hist = stackalloc int[256];
        foreach (var b in data) hist[b]++;
        double e = 0;
        foreach (var c in hist)
        {
            if (c == 0) continue;
            double p = (double)c / data.Length;
            e -= p * Math.Log2(p);
        }
        return e;
    }

    // -------------------------------------------------------------- strings

    public sealed record FoundString(long Offset, string Value, bool Wide);

    public static List<FoundString> ExtractStrings(BinaryFile bin, int minLength = 5, int maxResults = 20000)
    {
        var result = new List<FoundString>();
        long len = bin.FileLength;
        int chunk = 1 << 20;
        var buf = new byte[chunk];

        for (long off = 0; off < len && result.Count < maxResults; off += chunk)
        {
            int n = bin.ReadBytes(off, chunk).Length;
            if (n == 0) break;
            bin.ReadBytes(off, chunk).AsSpan(0, n).CopyTo(buf);
            ScanRun(buf, n, off, minLength, result);
        }
        return result;
    }

    private static void ScanRun(byte[] buf, int n, long baseOff, int minLen, List<FoundString> result)
    {
        int i = 0;
        while (i < n)
        {
            // ascii run
            if (buf[i] >= 0x20 && buf[i] < 0x7F)
            {
                int j = i;
                while (j < n && buf[j] >= 0x20 && buf[j] < 0x7F) j++;
                if (j - i >= minLen && j < n && buf[j] == 0)
                    result.Add(new FoundString(baseOff + i, Encoding.ASCII.GetString(buf, i, j - i), false));
                i = Math.Max(j + 1, i + 1);
                continue;
            }
            // utf-16le run: pattern ch,0
            if (i + 1 < n && buf[i] >= 0x20 && buf[i] < 0x7F && buf[i + 1] == 0)
            {
                int j = i;
                while (j + 1 < n && buf[j] >= 0x20 && buf[j] < 0x7F && buf[j + 1] == 0) j += 2;
                int chars = (j - i) / 2;
                if (chars >= minLen && j + 1 < n && buf[j] == 0 && buf[j + 1] == 0)
                    result.Add(new FoundString(baseOff + i, Encoding.Unicode.GetString(buf, i, chars * 2), true));
                i = Math.Max(j + 2, i + 1);
                continue;
            }
            i++;
        }
    }

    // -------------------------------------------------------------- packers

    public sealed record PackerHit(string Name, string Detail);

    public static List<PackerHit> DetectPackers(BinaryFile bin)
    {
        var hits = new List<PackerHit>();
        foreach (var s in bin.Sections)
        {
            var nm = s.Name.Trim('\0');
            if (nm.StartsWith("UPX", StringComparison.OrdinalIgnoreCase))
                hits.Add(new PackerHit("UPX", $"section {nm}"));
            if (nm is ".aspack" or ".adata" or ".petite" or ".mpress1" or ".mpress2" or "MPRESS1" or "MPRESS2")
                hits.Add(new PackerHit(nm.TrimStart('.'), $"section {nm}"));
            if (nm is "Themida" or ".winlice")
                hits.Add(new PackerHit("Themida", $"section {nm}"));
        }

        // heuristic: tiny raw exec section with huge virtual size + very high entropy
        foreach (var s in bin.Sections)
        {
            if (s.Executable && s.RawSize > 0 && s.VirtualSize > s.RawSize * 4 && s.Entropy > 7.2)
            {
                hits.Add(new PackerHit("possible-packed", $"section {s.Name.Trim('\0')}: entropy {s.Entropy:F2}, raw {s.RawSize}, virtual {s.VirtualSize}"));
                break;
            }
        }

        // entropy of whole first 64KB
        var head = bin.ReadBytes(0, 1 << 16);
        double e = ShannonEntropy(head);
        if (e > 7.5 && bin is not RawFile)
            hits.Add(new PackerHit("high-entropy", $"header entropy {e:F2}"));

        if (bin is PeFile pe && pe.Imports.Count == 0 && !pe.IsManaged)
            hits.Add(new PackerHit("no-imports", "PE has no import directory entries"));

        return hits;
    }

    // -------------------------------------------------------------- xrefs

    public sealed record Xref(ulong From, ulong To, string Kind, string Text);

    /// <summary>Find references to a VA inside one executable section (direct calls/jumps, RIP-relative lea/mov).</summary>
    public static List<Xref> FindXrefs(BinaryFile bin, ulong targetVa, CpuArch arch)
    {
        var refs = new List<Xref>();
        foreach (var s in bin.Sections)
        {
            if (!s.Executable || s.RawSize == 0) continue;
            var code = bin.ReadBytes(s.FileOffset, (int)Math.Min(s.RawSize, 16 << 20));
            if (arch == CpuArch.X64 || arch == CpuArch.X86)
            {
                var ins = X86Disassembler.DecodeRange(arch == CpuArch.X64, code, s.Va, 400000);
                foreach (var i2 in ins)
                {
                    if (i2.Group is InsGroup.Call or InsGroup.Jump && i2.Target == targetVa)
                        refs.Add(new Xref(i2.Address, targetVa, i2.Group == InsGroup.Call ? "call" : "jmp", i2.Text));
                    else if ((i2.Mnemonic is "lea" or "mov" or "cmp" or "push") && i2.Operands.Contains("rip"))
                    {
                        // compute rip-relative target from disp inside [rip+X]
                        int p = i2.Operands.IndexOf("[rip");
                        if (p >= 0)
                        {
                            var seg = i2.Operands.Substring(p).Trim('[', ']');
                            int plus = seg.IndexOf('+');
                            if (plus > 0 && long.TryParse(seg[(plus + 1)..].Replace("0x", ""), System.Globalization.NumberStyles.HexNumber, null, out long disp))
                            {
                                ulong t = i2.End + (ulong)disp;
                                if (t == targetVa) refs.Add(new Xref(i2.Address, targetVa, "data", i2.Text));
                            }
                        }
                    }
                }
            }
            else if (arch == CpuArch.Arm64)
            {
                var ins = Arm64Disassembler.DecodeRange(code, s.Va, 400000);
                foreach (var i2 in ins)
                {
                    if (i2.Target == targetVa && i2.Group is InsGroup.Call or InsGroup.Jump or InsGroup.CondJump)
                        refs.Add(new Xref(i2.Address, targetVa, i2.Group == InsGroup.Call ? "call" : "jmp", i2.Text));
                    else if (i2.Mnemonic is "adrp" or "adr" && i2.Target == targetVa)
                        refs.Add(new Xref(i2.Address, targetVa, "page", i2.Text));
                }
            }
        }
        return refs;
    }

    /// <summary>Disassemble one executable section for listings.</summary>
    public static List<Instruction> DisassembleSection(BinaryFile bin, SectionInfo s, CpuArch arch)
    {
        var code = bin.ReadBytes(s.FileOffset, (int)Math.Min(s.RawSize, 32 << 20));
        return arch switch
        {
            CpuArch.X64 => X86Disassembler.DecodeRange(true, code, s.Va),
            CpuArch.X86 => X86Disassembler.DecodeRange(false, code, s.Va),
            CpuArch.Arm64 => Arm64Disassembler.DecodeRange(code, s.Va),
            _ => new List<Instruction>()
        };
    }
}
