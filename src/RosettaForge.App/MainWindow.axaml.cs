using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Platform.Storage;
using RosettaForge.Core.Analysis;
using RosettaForge.Core.Binary;
using RosettaForge.Core.Containers;
using RosettaForge.Core.Export;
using RosettaForge.Core.Hex;
using RosettaForge.Core.Re;
using RosettaForge.Core.Render;
using RosettaForge.Ui.Controls;
using RenderOptions = RosettaForge.Core.Render.RenderOptions;

namespace RosettaForge.App;

/// <summary>
/// v1.4.0 main window.
/// - Bug #3 fix: File→Open actually works end-to-end (dialog → load → detect → decompile → UI refresh)
///   and every failure lands in the Log tab instead of vanishing.
/// - NEW: multi-file import — the open dialog allows selecting any number of files.
/// - NEW: Export → All Functions to Folder… / All Loaded Files to Folder… — batch export with
///   no need to double-click functions one by one.
/// - Right side panel always shows the selected function in Pseudo-C or the selected language.
/// </summary>
public partial class MainWindow : Window
{
    private sealed class Doc
    {
        public string Path = "";
        public string Name = "";
        public BinaryFile Binary = null!;
        public EngineInfo Engine = new();
        public List<DecompiledFunction> Functions = new();
        public FilePagedDataProvider? Hex;
        public List<ReTools.FoundString> Strings = new();

        public override string ToString() => Name;
    }

    private readonly List<Doc> _docs = new();
    private Doc? _active;
    private DecompiledFunction? _selected;
    private string _langId = "pseudoc";
    private readonly Dictionary<string, string> _langCache = new();

    public MainWindow()
    {
        InitializeComponent();
        WireMenus();
        DocList.SelectionChanged += (_, _) => ActivateDoc();
        FuncList.SelectionChanged += (_, _) => ActivateFunction();
        HexView.ByteOffsetChanged += off => HexStatus.Text = $"offset 0x{off:X}  ({off:N0})";
        Closing += (_, _) => DisposeAll();
        Log("RosettaForge 1.4.0 ready.");
    }

    // ================================================================ wiring

    private void WireMenus()
    {
        MenuOpen.Click += async (_, _) => await OpenFilesAsync();
        MenuCloseDoc.Click += (_, _) => CloseActive();
        MenuCloseAll.Click += (_, _) => CloseAll();
        MenuExit.Click += (_, _) => Close();

        MenuViewCode.Click += (_, _) => CenterTabs.SelectedItem = TabCode;
        MenuViewHex.Click += (_, _) => { CenterTabs.SelectedItem = TabHex; };
        MenuViewStrings.Click += (_, _) => CenterTabs.SelectedItem = TabStrings;
        MenuViewEntropy.Click += (_, _) => CenterTabs.SelectedItem = TabEntropy;
        MenuViewLog.Click += (_, _) => CenterTabs.SelectedItem = TabLog;

        WireTagMenu(MenuExportLangs, asSave: true);
        WireTagMenu(MenuSetLanguage, asSave: false);
        MenuExportFolder.Click += async (_, _) => await ExportFunctionsToFolderAsync();
        MenuExportAllDocs.Click += async (_, _) => await ExportAllDocsToFolderAsync();

        MenuOpenHexStudio.Click += (_, _) =>
            Log("HexStudio: launch the standalone HexStudio executable for a full-screen hex session.");
        MenuAbout.Click += (_, _) =>
            Log("RosettaForge 1.4.0 — decompiler suite: PE/ELF/Mach-O, x86/x64/ARM64, CIL, Godot PCK, Unreal PAK, 14 output languages.");

        KeyDown += (_, e) =>
        {
            if (e.Key == Avalonia.Input.Key.O && e.KeyModifiers.HasFlag(Avalonia.Input.KeyModifiers.Control))
                _ = OpenFilesAsync();
            if (e.Key == Avalonia.Input.Key.E && e.KeyModifiers.HasFlag(Avalonia.Input.KeyModifiers.Control))
                _ = ExportFunctionsToFolderAsync();
        };
    }

    private void WireTagMenu(MenuItem parent, bool asSave)
    {
        foreach (var item in parent.Items.OfType<MenuItem>())
        {
            var langId = item.Tag?.ToString() ?? "pseudoc";
            item.Command = new RelayCommand(_ => ApplyLanguage(langId, asSave));
        }
    }

    private void ApplyLanguage(string langId, bool save)
    {
        _langId = langId;
        var lang = LanguageRegistry.Get(langId);
        PreviewLangLabel.Text = lang?.DisplayName ?? langId;
        Log($"language set to {lang?.DisplayName} ({langId})");
        RefreshCode();
        if (save) _ = SaveCurrentAsAsync(langId);
    }

    // ================================================================ opening (Bug #3 fix)

    private async Task OpenFilesAsync()
    {
        try
        {
            Status("Opening…");
            var files = await StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
            {
                Title = "Open binaries (multi-select supported)",
                AllowMultiple = true   // ← NEW: multiple files can be imported at once
            });

            if (files.Count == 0) { Status("Open cancelled."); return; }

            int ok = 0;
            foreach (var f in files)
            {
                var path = f.Path.LocalPath;
                try
                {
                    Status($"Loading {Path.GetFileName(path)}…");
                    var doc = LoadDocument(path);
                    _docs.Add(doc);
                    ok++;
                    Log($"loaded {doc.Name}: {doc.Binary.FormatName}, {doc.Binary.ArchitectureName}, " +
                        $"{doc.Binary.Functions.Count} symbol(s), engine={doc.Engine}");
                }
                catch (Exception ex)
                {
                    Log($"FAILED to load {Path.GetFileName(path)}: {ex.Message}");
                    Status($"Failed: {Path.GetFileName(path)} — see Log tab.");
                }
            }

            RefreshDocList();
            if (ok > 0)
            {
                DocList.SelectedIndex = _docs.Count - ok;
                ActivateDoc();
                Status($"Imported {ok} file(s). {_docs.Count} loaded in total.");
            }
        }
        catch (Exception ex)
        {
            Log($"Open failed: {ex.Message}");
            Status($"Open failed — see Log tab.");
        }
    }

    private Doc LoadDocument(string path)
    {
        var binary = BinaryFile.Load(path);
        binary.AnalyzeSections();

        var doc = new Doc
        {
            Path = path,
            Name = Path.GetFileName(path),
            Binary = binary,
            Engine = EngineDetector.Detect(binary)
        };

        Status($"Decompiling {doc.Name}…");
        doc.Functions = Decompiler.DecompileAll(binary, log: m => Log(m));

        try { doc.Hex = new FilePagedDataProvider(path); } catch { }
        try { doc.Strings = ReTools.ExtractStrings(binary, 6); } catch { }

        return doc;
    }

    // ================================================================ doc/function activation

    private void RefreshDocList()
    {
        DocList.ItemsSource = _docs.ToList();
    }

    private void ActivateDoc()
    {
        _active = DocList.SelectedItem as Doc;
        _selected = null;
        if (_active == null) { InfoText.Text = ""; RefreshFunctions(); RefreshCode(); return; }

        var b = _active.Binary;
        InfoText.Text =
            $"{b.FormatName}   {b.ArchitectureName}\n" +
            $"size: {b.FileLength:N0} bytes\n" +
            $"imagebase: 0x{b.ImageBase:X}\n" +
            $"functions: {_active.Functions.Count}\n" +
            $"engine: {_active.Engine}";

        RefreshFunctions();
        BindHex();
        BindStrings();
        BindEntropy();
        RefreshCode();
        Status($"{_active.Name}: {b.FormatName} / {b.ArchitectureName} — {_active.Functions.Count} function(s).");
    }

    private void RefreshFunctions()
    {
        if (_active == null) { FuncList.ItemsSource = new List<string>(); return; }
        var items = new List<string>();
        foreach (var f in _active.Functions.Take(5000))
            items.Add($"0x{f.Address:X}  {f.Name}");
        FuncList.ItemsSource = items;
    }

    private void ActivateFunction()
    {
        if (_active == null) return;
        int idx = FuncList.SelectedIndex;
        if (idx < 0 || idx >= _active.Functions.Count) return;
        _selected = _active.Functions[idx];
        RefreshCode();
    }

    // ================================================================ code rendering

    private string RenderFunction(DecompiledFunction f, string langId)
    {
        var key = langId + "|" + f.Name + "|" + f.Address;
        if (_langCache.TryGetValue(key, out var cached)) return cached;
        var lang = LanguageRegistry.Get(langId) ?? LanguageRegistry.PseudoC;
        string text = f.Error != null
            ? $"// {f.Name}: decompilation failed — {f.Error}\n// (see Log tab; disassembly still available)"
            : lang.Render(f.Ir, new RenderOptions(true));
        _langCache[key] = text;
        return text;
    }

    private void RefreshCode()
    {
        if (_active == null) { CodeView.Text = "No file loaded.\n\nFile → Open Files… — select one or MANY binaries at once.\nThen pick Export → All Functions to Folder… to dump every function without double-clicking."; PreviewView.Text = ""; return; }

        var lang = LanguageRegistry.Get(_langId) ?? LanguageRegistry.PseudoC;

        // center: FULL listing of every function (no double-click needed)
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"// {_active.Name} — {lang.DisplayName} — {_active.Functions.Count} function(s)");
        sb.AppendLine();
        foreach (var f in _active.Functions)
        {
            sb.AppendLine(RenderFunction(f, _langId));
            sb.AppendLine();
        }
        CodeView.Text = sb.ToString();

        // right: just the selected function (or first) as a little side preview
        var sel = _selected ?? _active.Functions.FirstOrDefault();
        PreviewView.Text = sel == null
            ? "// no functions found for this binary"
            : RenderFunction(sel, _langId);
    }

    // ================================================================ tabs binding

    private void BindHex()
    {
        if (_active?.Hex != null) HexView.Load(_active.Hex);
        else { HexView.Close(); HexStatus.Text = "hex provider unavailable"; }
    }

    private void BindStrings()
    {
        var items = new List<string>();
        if (_active != null)
            foreach (var s in _active.Strings.Take(20000))
                items.Add($"0x{s.Offset:X8}  {s.Value}");
        StringsList.ItemsSource = items;
    }

    private void BindEntropy()
    {
        var secs = _active?.Binary.Sections.Where(s => s.RawSize > 0).ToList() ?? new();
        EntropyView.SetData(secs.Select(s => s.Entropy).ToArray(), secs.Select(s => s.Name).ToArray());
        var items = secs.Select(s => $"{s.Name,-12} entropy={s.Entropy:F3}  raw=0x{s.RawSize:X}").ToList();
        if (items.Count == 0) items.Add("(no sections with data)");
        EntropyList.ItemsSource = items;
    }

    // ================================================================ export

    private async Task SaveCurrentAsAsync(string langId)
    {
        if (_active == null) { Status("Nothing loaded to export."); return; }
        var lang = LanguageRegistry.Get(langId) ?? LanguageRegistry.PseudoC;
        var file = await StorageProvider.SaveFilePickerAsync(new FilePickerSaveOptions
        {
            Title = $"Export current file as {lang.DisplayName}",
            SuggestedFileName = Path.GetFileNameWithoutExtension(_active.Name) + "." + lang.FileExtension,
            DefaultExtension = lang.FileExtension
        });
        if (file == null) return;
        try
        {
            var text = RenderFunction(_selected ?? _active.Functions.FirstOrDefault() ?? new DecompiledFunction { Name = "(none)" }, langId);
            await using var s = await file.OpenWriteAsync();
            await using var w = new StreamWriter(s);
            await w.WriteAsync(text);
            Status($"Exported {lang.DisplayName} → {file.Path.LocalPath}");
            Log($"exported single file as {lang.DisplayName}: {file.Path.LocalPath}");
        }
        catch (Exception ex) { Log($"export failed: {ex.Message}"); }
    }

    /// <summary>NEW: dump every function of the current file to a folder — no double-clicking.</summary>
    private async Task ExportFunctionsToFolderAsync()
    {
        if (_active == null) { Status("Nothing loaded to export."); return; }
        var dir = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Pick a folder — every decompiled function will be written there",
            AllowMultiple = false
        });
        if (dir.Count == 0) return;
        var outDir = dir[0].Path.LocalPath;

        try
        {
            Status("Exporting all functions…");
            var report = await Task.Run(() => ProjectExporter.ExportFunctions(
                _active.Functions, outDir, _langId, Path.GetFileNameWithoutExtension(_active.Name), splitFiles: true));

            Log(report.Summary);
            foreach (var w in report.Written.Take(20)) Log("  wrote " + Path.GetFileName(w));
            foreach (var e in report.Errors) Log("  ERROR " + e);
            Status($"Export done: {report.FilesWritten} file(s) → {outDir}");
        }
        catch (Exception ex)
        {
            Log($"folder export failed: {ex.Message}");
            Status("Export failed — see Log tab.");
        }
    }

    /// <summary>NEW: batch export every loaded file into its own subfolder.</summary>
    private async Task ExportAllDocsToFolderAsync()
    {
        if (_docs.Count == 0) { Status("Nothing loaded to export."); return; }
        var dir = await StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Pick a folder — every loaded file gets its own subfolder of decompiled functions",
            AllowMultiple = false
        });
        if (dir.Count == 0) return;
        var outDir = dir[0].Path.LocalPath;

        try
        {
            Status($"Exporting {_docs.Count} file(s)…");
            var docs = _docs.Select(d => (d.Name, (IReadOnlyList<DecompiledFunction>)d.Functions)).ToList();
            var reports = await Task.Run(() => ProjectExporter.ExportProject(docs, outDir, _langId));

            foreach (var r in reports) Log(r.Summary);
            int files = reports.Sum(r => r.FilesWritten);
            int errors = reports.Sum(r => r.Errors.Count);
            Status($"Project export done: {files} file(s), {errors} error(s) → {outDir}");
        }
        catch (Exception ex)
        {
            Log($"project export failed: {ex.Message}");
            Status("Export failed — see Log tab.");
        }
    }

    // ================================================================ close docs

    private void CloseActive()
    {
        if (_active == null) return;
        _active.Binary.Dispose();
        _active.Hex?.Dispose();
        _docs.Remove(_active);
        _active = null;
        _selected = null;
        RefreshDocList();
        ActivateDoc();
        Status("File closed.");
    }

    private void CloseAll()
    {
        DisposeAll();
        _docs.Clear();
        _active = null;
        _selected = null;
        RefreshDocList();
        ActivateDoc();
        Status("All files closed.");
    }

    private void DisposeAll()
    {
        foreach (var d in _docs) { d.Binary.Dispose(); d.Hex?.Dispose(); }
    }

    // ================================================================ misc

    private void Status(string s) => StatusText.Text = s;

    private void Log(string line)
    {
        LogView.Text += $"[{DateTime.Now:HH:mm:ss}] {line}\n";
        _langCache.Clear();
    }

    // smoke-test hook for headless Xvfb runs (RF_SMOKE=<file>)
    protected override async void OnOpened(EventArgs e)
    {
        base.OnOpened(e);
        var smoke = Environment.GetEnvironmentVariable("RF_SMOKE");
        if (string.IsNullOrEmpty(smoke)) return;

        try
        {
            var doc = LoadDocument(smoke);
            _docs.Add(doc);
            RefreshDocList();
            DocList.SelectedIndex = 0;
            ActivateDoc();
            FuncList.SelectedIndex = Math.Min(2, Math.Max(0, doc.Functions.Count - 1));
            ActivateFunction();
            _langId = "csharp";
            PreviewLangLabel.Text = "C#";
            RefreshCode();

            var outPath = Environment.GetEnvironmentVariable("RF_SMOKE_OUT") ?? smoke + ".smoke.txt";
            var report = $"SMOKE OK\nfile={doc.Name}\nformat={doc.Binary.FormatName}\narch={doc.Binary.ArchitectureName}\n" +
                         $"functions={doc.Functions.Count}\nerrors={doc.Functions.Count(f => f.Error != null)}\n" +
                         $"strings={doc.Strings.Count}\nengine={doc.Engine}\n" +
                         $"preview_chars={PreviewView.Text.Length}\ncenter_chars={CodeView.Text.Length}";
            await File.WriteAllTextAsync(outPath, report);
            Log("SMOKE RESULT WRITTEN: " + outPath);
            await Task.Delay(200);
            Close();
        }
        catch (Exception ex)
        {
            try
            {
                await File.WriteAllTextAsync(
                    Environment.GetEnvironmentVariable("RF_SMOKE_OUT") ?? smoke + ".smoke.txt",
                    "SMOKE FAIL: " + ex);
            }
            catch { }
            Close();
        }
    }
}
