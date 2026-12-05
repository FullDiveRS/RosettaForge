using RosettaForge.Core.Binary;

namespace RosettaForge.Core.Containers;

public sealed class EngineInfo
{
    public string Engine = "Unknown";
    public string Detail = "";
    public List<string> Artifacts = new(); // discovered container files next to the binary
    public bool IsIl2Cpp;

    public override string ToString() => Detail.Length > 0 ? $"{Engine} ({Detail})" : Engine;
}

public static class EngineDetector
{
    public static EngineInfo Detect(BinaryFile bin)
    {
        var info = new EngineInfo();

        // managed .NET / Mono (incl. Unity's Mono)
        if (bin.IsManaged)
        {
            info.Engine = ".NET / Mono (CLI)";
            info.Detail = "managed assembly";
        }

        // scan strings for engine fingerprints
        var strings = Re.ReTools.ExtractStrings(bin, 6, 40000);
        bool Has(string needle) => strings.Any(s => s.Value.Contains(needle, StringComparison.OrdinalIgnoreCase));

        if (Has("Godot Engine") || Has("godot"))
        {
            info.Engine = info.Engine == "Unknown" ? "Godot" : info.Engine;
            if (info.Engine == "Godot") info.Detail = "godot fingerprint in strings";
        }
        if (Has("Unity") && (Has("UnityEngine") || Has("unityplayer")))
        {
            info.Engine = "Unity";
            info.Detail = "unity fingerprint";
        }
        if (Has("UnrealEngine") || Has("UnrealBuildTool") || Has("UE4") || Has("UE5"))
        {
            info.Engine = "Unreal Engine";
            info.Detail = "unreal fingerprint";
        }
        if (Has("Stride") || Has("SiliconStudio"))
        {
            info.Engine = "Stride";
            info.Detail = "stride fingerprint";
        }
        if (Has("IL2CPP") || Has("il2cpp"))
        {
            info.Engine = info.Engine == "Unknown" ? "IL2CPP (Unity)" : info.Engine + " + IL2CPP";
            info.IsIl2Cpp = true;
        }

        // artifacts next to the binary
        try
        {
            var dir = Path.GetDirectoryName(Path.GetFullPath(bin.FilePath));
            if (!string.IsNullOrEmpty(dir) && Directory.Exists(dir))
            {
                foreach (var f in Directory.EnumerateFiles(dir, "*", SearchOption.TopDirectoryOnly))
                {
                    var ext = Path.GetExtension(f).ToLowerInvariant();
                    var name = Path.GetFileName(f);
                    if (ext == ".pck" || name == "game.pck") info.Artifacts.Add(f);
                    else if (ext == ".pak") info.Artifacts.Add(f);
                    else if (name == "global-metadata.dat") { info.Artifacts.Add(f); info.IsIl2Cpp = true; }
                    else if (name == "globalgamemanagers" || name.StartsWith("data.unity3d")) info.Artifacts.Add(f);
                }
            }
        }
        catch { }

        if (info.Artifacts.Count > 0 && info.Engine == "Unknown")
        {
            var ext = Path.GetExtension(info.Artifacts[0]).ToLowerInvariant();
            info.Engine = ext == ".pck" ? "Godot" : ext == ".pak" ? "Unreal Engine" : "Unity";
        }

        return info;
    }
}
