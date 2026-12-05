using System.Text;
using RosettaForge.Core.Analysis;
using RosettaForge.Core.Render;

namespace RosettaForge.Core.Export;

public sealed class ExportReport
{
    public string OutDir = "";
    public string Language = "";
    public int FunctionCount;
    public int FilesWritten;
    public List<string> Written = new();
    public List<string> Errors = new();

    public string Summary =>
        $"{FilesWritten} file(s) written for {FunctionCount} function(s) [{Language}] -> {OutDir}";
}

/// <summary>
/// v1.4.0: one-click batch export. Writes every decompiled function of a
/// (or every loaded) binary to a folder — one file per function plus a
/// combined listing — with NO need to double-click functions one by one.
/// </summary>
public static class ProjectExporter
{
    /// <summary>Export all functions of one binary to a folder in the given language.</summary>
    public static ExportReport ExportFunctions(IEnumerable<DecompiledFunction> functions, string outDir,
        string langId, string fileStem, bool splitFiles = true)
    {
        var lang = LanguageRegistry.Get(langId) ?? LanguageRegistry.PseudoC;
        Directory.CreateDirectory(outDir);

        var report = new ExportReport { OutDir = outDir, Language = lang.DisplayName };
        var combined = new StringBuilder();
        var index = new StringBuilder();

        var list = functions.ToList();
        report.FunctionCount = list.Count;

        combined.AppendLine($"// RosettaForge 1.4.0 export — {fileStem}");
        combined.AppendLine($"// language: {lang.DisplayName}   functions: {list.Count}");
        combined.AppendLine();

        index.AppendLine($"RosettaForge 1.4.0 export index");
        index.AppendLine($"binary : {fileStem}");
        index.AppendLine($"lang   : {lang.DisplayName} (.{lang.FileExtension})");
        index.AppendLine($"count  : {list.Count}");
        index.AppendLine();

        int ok = 0;
        foreach (var fn in list)
        {
            try
            {
                string code = lang.Render(fn.Ir, new RenderOptions(IncludeBanner: true));
                string safeName = Decompiler.Sanitize(fn.Name);
                string fileName = splitFiles ? $"{safeName}_{fn.Address:X}" : fileStem;
                string path = Path.Combine(outDir, $"{fileName}.{lang.FileExtension}");

                if (splitFiles)
                {
                    File.WriteAllText(path, code + Environment.NewLine);
                    report.Written.Add(path);
                }

                combined.AppendLine(code);
                combined.AppendLine();
                index.AppendLine($"0x{fn.Address,-10:X} {fn.Name}{(fn.Error != null ? $"   [error: {fn.Error}]" : "")}");
                ok++;
            }
            catch (Exception ex)
            {
                report.Errors.Add($"{fn.Name}: {ex.Message}");
            }
        }

        if (splitFiles)
        {
            var allPath = Path.Combine(outDir, $"_all.{lang.FileExtension}");
            File.WriteAllText(allPath, combined.ToString());
            report.Written.Add(allPath);
        }
        else
        {
            var singlePath = Path.Combine(outDir, $"{fileStem}.{lang.FileExtension}");
            File.WriteAllText(singlePath, combined.ToString());
            report.Written.Add(singlePath);
        }

        File.WriteAllText(Path.Combine(outDir, "_index.txt"), index.ToString());
        report.Written.Add(Path.Combine(outDir, "_index.txt"));
        report.FilesWritten = report.Written.Count + report.Errors.Count * 0 + ok * 0;
        report.FilesWritten = report.Written.Count;
        return report;
    }

    /// <summary>Export EVERY loaded binary into its own subfolder of the chosen target.</summary>
    public static List<ExportReport> ExportProject(IEnumerable<(string BinaryName, IReadOnlyList<DecompiledFunction> Functions)> docs,
        string outDir, string langId)
    {
        var reports = new List<ExportReport>();
        foreach (var (name, fns) in docs)
        {
            var stem = Path.GetFileNameWithoutExtension(name);
            var sub = Path.Combine(outDir, Decompiler.Sanitize(stem));
            reports.Add(ExportFunctions(fns, sub, langId, stem, splitFiles: true));
        }
        return reports;
    }
}
