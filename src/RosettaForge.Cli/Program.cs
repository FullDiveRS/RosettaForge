using RosettaForge.Core.Disasm;
using RosettaForge.Core.Analysis;
using RosettaForge.Core.Binary;
using RosettaForge.Core.Containers;
using RosettaForge.Core.Export;
using RosettaForge.Core.Hex;
using RosettaForge.Core.Re;
using RosettaForge.Core.Render;

namespace RosettaForge.Cli;

public static class Program
{
    public static int Main(string[] args)
    {
        try
        {
            if (args.Length == 0) { PrintHelp(); return 2; }
            var cmd = args[0].ToLowerInvariant();
            var rest = args.Skip(1).ToArray();

            return cmd switch
            {
                "analyze" => CmdAnalyze(rest),
                "functions" => CmdFunctions(rest),
                "disasm" => CmdDisasm(rest),
                "decompile" => CmdDecompile(rest),
                "export" => CmdExport(rest),
                "hexdump" => CmdHexDump(rest),
                "strings" => CmdStrings(rest),
                "entropy" => CmdEntropy(rest),
                "xrefs" => CmdXrefs(rest),
                "engines" => CmdEngines(rest),
                "extract" => CmdExtract(rest),
                "langs" => CmdLangs(rest),
                "version" => CmdVersion(rest),
                "help" or "--help" or "-h" => HelpOk(),
                _ => Unknown(cmd)
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"rfcli: {ex.Message}");
            return 1;
        }
    }

    // ---------------------------------------------------------------- commands

    private static int CmdAnalyze(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli analyze <file>"); return 2; }
        using var bin = BinaryFile.Load(a[0]);
        bin.AnalyzeSections();
        var engine = EngineDetector.Detect(bin);
        var packers = ReTools.DetectPackers(bin);

        Console.WriteLine($"file      : {bin.FilePath}");
        Console.WriteLine($"size      : {bin.FileLength:N0} bytes");
        Console.WriteLine($"format    : {bin.FormatName}");
        Console.WriteLine($"arch      : {bin.ArchitectureName}");
        Console.WriteLine($"imagebase : 0x{bin.ImageBase:X}");
        Console.WriteLine($"entry     : 0x{bin.EntryPoint:X}");
        Console.WriteLine($"managed   : {bin.IsManaged}");
        Console.WriteLine($"sections  : {bin.Sections.Count}");
        foreach (var s in bin.Sections)
            Console.WriteLine($"  {s.Name,-10} va=0x{s.Va:X10} raw=0x{s.RawSize:X} file=0x{s.FileOffset:X} exec={s.Executable} entropy={s.Entropy:F2}");
        Console.WriteLine($"functions : {bin.Functions.Count} symbol(s)");
        Console.WriteLine($"engine    : {engine}");
        if (engine.Artifacts.Count > 0) Console.WriteLine($"artifacts : {string.Join(", ", engine.Artifacts.Select(Path.GetFileName))}");
        foreach (var p in packers) Console.WriteLine($"packer    : {p.Name} — {p.Detail}");
        foreach (var n in bin.Notes) Console.WriteLine($"note      : {n}");
        return 0;
    }

    private static int CmdFunctions(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli functions <file>"); return 2; }
        using var bin = BinaryFile.Load(a[0]);
        foreach (var f in bin.Functions)
            Console.WriteLine($"0x{f.Address,-10:X} {f.Size,6} {f.Kind} {f.Name}");
        return 0;
    }

    private static int CmdDisasm(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli disasm <file> [--section name] [--addr 0xX --len N]"); return 2; }
        using var bin = BinaryFile.Load(a[0]);
        List<Instruction> ins;
        string? sec = Opt(a, "--section");
        if (sec != null)
        {
            var s = bin.Sections.FirstOrDefault(x => x.Name == sec) ?? throw new ArgumentException($"no section {sec}");
            ins = ReTools.DisassembleSection(bin, s, bin.Arch);
        }
        else
        {
            ulong addr = ParseU64(Opt(a, "--addr") ?? bin.EntryPoint.ToString());
            int len = int.Parse(Opt(a, "--len") ?? "256");
            if (!bin.TryVaToFileOffset(addr, out long off)) { Console.Error.WriteLine("bad addr"); return 1; }
            var code = bin.ReadBytes(off, len);
            ins = bin.Arch switch
            {
                CpuArch.X64 => X86Disassembler.DecodeRange(true, code, addr),
                CpuArch.X86 => X86Disassembler.DecodeRange(false, code, addr),
                CpuArch.Arm64 => Arm64Disassembler.DecodeRange(code, addr),
                _ => throw new NotSupportedException("arch")
            };
        }
        foreach (var i in ins) Console.WriteLine(i);
        return 0;
    }

    private static int CmdDecompile(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli decompile <file> [--lang pseudoc] [--func name|0xADDR] [-o out.ext]"); return 2; }
        string langId = Opt(a, "--lang") ?? "pseudoc";
        string? funcSel = Opt(a, "--func");
        string? outPath = Opt(a, "-o");

        using var bin = BinaryFile.Load(a[0]);
        var fns = Decompiler.DecompileAll(bin, log: m => Console.Error.WriteLine("[log] " + m));
        var lang = LanguageRegistry.Get(langId) ?? throw new ArgumentException($"unknown lang {langId} (try: rfcli langs)");

        if (funcSel != null)
        {
            ulong addr = funcSel.StartsWith("0x") ? Convert.ToUInt64(funcSel[2..], 16) : 0;
            var fn = fns.FirstOrDefault(f => f.Name.Contains(funcSel, StringComparison.OrdinalIgnoreCase) || (addr != 0 && f.Address == addr))
                     ?? throw new ArgumentException($"function '{funcSel}' not found");
            var text = lang.Render(fn.Ir, new RenderOptions(true));
            WriteOut(outPath ?? Path.ChangeExtension(funcSel, "." + lang.FileExtension), text);
            return 0;
        }

        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"// RosettaForge 1.4.0 — {Path.GetFileName(bin.FilePath)} — {lang.DisplayName}");
        sb.AppendLine();
        foreach (var f in fns)
        {
            if (f.Error != null) sb.AppendLine($"// {f.Name}: FAILED ({f.Error})");
            sb.AppendLine(lang.Render(f.Ir, new RenderOptions(true)));
            sb.AppendLine();
        }
        WriteOut(outPath ?? Path.ChangeExtension(bin.FilePath, ".decomp." + lang.FileExtension), sb.ToString());
        return 0;
    }

    /// <summary>v1.4.0: batch export to a folder — one file per function + _all + _index.</summary>
    private static int CmdExport(string[] a)
    {
        if (a.Length < 2) { Console.Error.WriteLine("usage: rfcli export <file> --lang <lang> --out-dir <dir> [--split=false]"); return 2; }
        string langId = Opt(a, "--lang") ?? "pseudoc";
        string? outDir = Opt(a, "--out-dir") ?? Opt(a, "--outdir");
        bool split = (Opt(a, "--split") ?? "true") != "false";

        using var bin = BinaryFile.Load(a[0]);
        var fns = Decompiler.DecompileAll(bin, log: m => Console.Error.WriteLine("[log] " + m));
        var stem = Path.GetFileNameWithoutExtension(bin.FilePath);
        var report = ProjectExporter.ExportFunctions(fns, outDir ?? stem + "_export", langId, stem, split);
        Console.WriteLine(report.Summary);
        foreach (var e in report.Errors) Console.Error.WriteLine("error: " + e);
        return report.Errors.Count == 0 ? 0 : 1;
    }

    /// <summary>Bug #1 fix: dumps the ENTIRE file (or a range) via the paged provider.</summary>
    private static int CmdHexDump(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli hexdump <file> [--offset 0xX] [--len N] [-o out.txt]"); return 2; }
        long offset = (long)ParseU64(Opt(a, "--offset") ?? "0");
        long? len = Opt(a, "--len") is { } l ? (long)ParseU64(l) : null;
        string? outPath = Opt(a, "-o");

        using var p = new FilePagedDataProvider(a[0]);
        Console.Error.WriteLine($"hexdump {p.Path} ({p.Length:N0} bytes)");
        if (outPath == null)
        {
            foreach (var row in HexFormatter.DumpAll(p, offset, len == null ? null : offset + len.Value))
                Console.WriteLine(row);
        }
        else
        {
            using var w = new StreamWriter(outPath);
            foreach (var row in HexFormatter.DumpAll(p, offset, len == null ? null : offset + len.Value))
                w.WriteLine(row);
            Console.Error.WriteLine($"written {outPath}");
        }
        return 0;
    }

    private static int CmdStrings(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli strings <file> [--min N]"); return 2; }
        int min = int.Parse(Opt(a, "--min") ?? "5");
        using var bin = BinaryFile.Load(a[0]);
        foreach (var s in ReTools.ExtractStrings(bin, min))
            Console.WriteLine($"0x{s.Offset:X10} {(s.Wide ? "utf16" : "ascii")}  {s.Value}");
        return 0;
    }

    private static int CmdEntropy(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli entropy <file>"); return 2; }
        using var bin = BinaryFile.Load(a[0]);
        bin.AnalyzeSections();
        foreach (var s in bin.Sections)
            Console.WriteLine($"{s.Name,-10} entropy={s.Entropy:F3}  {new string('#', (int)(s.Entropy * 8))}");
        return 0;
    }

    private static int CmdXrefs(string[] a)
    {
        if (a.Length < 2) { Console.Error.WriteLine("usage: rfcli xrefs <file> 0xADDRESS"); return 2; }
        using var bin = BinaryFile.Load(a[0]);
        ulong target = ParseU64(a[1]);
        foreach (var x in ReTools.FindXrefs(bin, target, bin.Arch))
            Console.WriteLine($"0x{x.From:X}  {x.Kind,-5} -> 0x{x.To:X}   {x.Text}");
        return 0;
    }

    private static int CmdEngines(string[] a)
    {
        if (a.Length == 0) { Console.Error.WriteLine("usage: rfcli engines <file>"); return 2; }
        using var bin = BinaryFile.Load(a[0]);
        Console.WriteLine(EngineDetector.Detect(bin));
        return 0;
    }

    private static int CmdExtract(string[] a)
    {
        int idx = Array.IndexOf(a, "--out-dir");
        string? outDir = idx >= 0 && idx + 1 < a.Length ? a[idx + 1] : null;
        if (a.Length == 0 || outDir == null) { Console.Error.WriteLine("usage: rfcli extract <container.pck|.pak> --out-dir <dir>"); return 2; }
        var files = ContainerExtractor.ExtractAll(a[0], outDir, log: m => Console.WriteLine(m));
        Console.WriteLine($"extracted {files.Count} file(s) -> {outDir}");
        return 0;
    }

    private static int CmdLangs(string[] a)
    {
        foreach (var r in LanguageRegistry.All)
            Console.WriteLine($"{r.Id,-11} {r.DisplayName,-14} .{r.FileExtension}");
        return 0;
    }

    private static int CmdVersion(string[] a)
    {
        Console.WriteLine("RosettaForge 1.4.0");
        return 0;
    }

    // ---------------------------------------------------------------- helpers

    private static void WriteOut(string path, string text)
    {
        if (path == "-") Console.WriteLine(text);
        else { File.WriteAllText(path, text); Console.Error.WriteLine($"written {path}"); }
    }

    private static string? Opt(string[] a, string name)
    {
        int i = Array.IndexOf(a, name);
        return i >= 0 && i + 1 < a.Length ? a[i + 1] : null;
    }

    private static ulong ParseU64(string s)
    {
        s = s.Trim();
        if (s.StartsWith("0x") || s.StartsWith("0X"))
            return Convert.ToUInt64(s[2..], 16);
        return ulong.Parse(s);
    }

    private static int HelpOk() { PrintHelp(); return 0; }
    private static int Unknown(string c) { Console.Error.WriteLine($"unknown command '{c}'"); PrintHelp(); return 2; }

    private static void PrintHelp()
    {
        Console.WriteLine("""
            RosettaForge 1.4.0 CLI (rfcli)

              analyze   <file>                        format/arch/sections/engine/packers
              functions <file>                        list discovered functions
              disasm    <file> [--section s|--addr 0xX --len N]
              decompile <file> [--lang LANG] [--func NAME|0xADDR] [-o out]
              export    <file> --lang LANG --out-dir DIR [--split=false]
              hexdump   <file> [--offset 0xX] [--len N] [-o out.txt]   (full file by default)
              strings   <file> [--min N]
              entropy   <file>
              xrefs     <file> 0xADDR
              engines   <file>
              extract   <container> --out-dir DIR     (Godot .pck / Unreal .pak)
              langs                                   list the 14 output languages
              version
            """);
    }
}
