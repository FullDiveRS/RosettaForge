using System.Text;

namespace RosettaForge.Core.Containers;

public sealed class ContainerEntry
{
    public string Path = "";
    public long Offset;      // in container file
    public long Size;
    public byte[]? Data;     // loaded on extract
}

public static class GodotPck
{
    public static bool LooksLikePck(byte[] head)
        => head.Length >= 4 && head[0] == 'G' && head[1] == 'D' && head[2] == 'P' && head[3] == 'C';

    /// <summary>Parse Godot PCK v1 / v2.</summary>
    public static List<ContainerEntry> Read(string path)
    {
        var entries = new List<ContainerEntry>();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var br = new BinaryReader(fs);

        uint magic = br.ReadUInt32();
        if (magic != 0x43504447) throw new InvalidDataException("not a GDPC file");
        uint packVersion = br.ReadUInt32();
        uint vmajor = br.ReadUInt32(), vminor = br.ReadUInt32(), vpatch = br.ReadUInt32();
        br.ReadBytes(16 * 4); // reserved
        uint fileCount = br.ReadUInt32();

        for (uint i = 0; i < fileCount && i < 1_000_000; i++)
        {
            uint pathLen = br.ReadUInt32();
            var pathBytes = br.ReadBytes((int)pathLen);
            var ppath = Encoding.UTF8.GetString(pathBytes).TrimEnd('\0').Replace("\\", "/");
            ulong offset = packVersion >= 2 ? br.ReadUInt64() : br.ReadUInt32();
            ulong size = packVersion >= 2 ? br.ReadUInt64() : br.ReadUInt32();
            br.ReadBytes(16); // md5
            if (packVersion >= 2)
            {
                uint flags = br.ReadUInt32();
                if ((flags & 4) != 0) throw new InvalidDataException($"entry {ppath}: directory-encoded v2 entry (unsupported)");
            }
            entries.Add(new ContainerEntry { Path = ppath, Offset = (long)offset, Size = (long)size });
        }
        return entries;
    }

    public static byte[] Extract(string path, ContainerEntry e)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        fs.Position = e.Offset;
        var buf = new byte[e.Size];
        int total = 0;
        while (total < e.Size)
        {
            int r = fs.Read(buf, total, (int)e.Size - total);
            if (r <= 0) break;
            total += r;
        }
        return buf;
    }
}

public static class UnrealPak
{
    public const uint PakMagic = 0x5A6F12E1;

    public static bool LooksLikePak(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            if (fs.Length < 240) return false;
            // footer sizes INCLUDING the magic dword: v8=44, v9=204, v10/v11=224 (+230 variants)
            foreach (var sz in new[] { 44, 204, 224, 221, 225, 230, 232 })
            {
                if (fs.Length < sz) continue;
                fs.Position = fs.Length - sz;
                var b = new byte[4];
                if (fs.Read(b, 0, 4) != 4) continue;
                uint m = (uint)(b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24));
                if (m == PakMagic) return true;
            }
            return false;
        }
        catch { return false; }
    }

    public static (uint Version, long IndexOffset, long IndexSize) ReadFooter(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        foreach (var sz in new[] { 44, 204, 224, 221, 225, 230, 232 })
        {
            if (fs.Length < sz) continue;
            fs.Position = fs.Length - sz;
            var b = new byte[4];
            if (fs.Read(b, 0, 4) != 4) continue;
            uint m = (uint)(b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24));
            if (m != PakMagic) continue;
            var tail = new byte[sz - 4];
            if (fs.Read(tail, 0, tail.Length) != tail.Length) continue;
            using var br = new BinaryReader(new MemoryStream(tail));
            uint version = br.ReadUInt32();
            long io = br.ReadInt64();
            long isz = br.ReadInt64();
            return (version, io, isz);
        }
        throw new InvalidDataException("no PAK footer found");
    }

    public static List<ContainerEntry> ReadIndex(string path)
    {
        var (version, idxOff, idxSize) = ReadFooter(path);
        var entries = new List<ContainerEntry>();
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        fs.Position = idxOff;
        using var br = new BinaryReader(fs);

        // mount point FString (length includes NUL — v1.0 fix)
        int mountLen = br.ReadInt32();
        if (mountLen > 0)
        {
            var mount = br.ReadBytes(mountLen);
        }
        else if (mountLen < 0)
        {
            var mountW = br.ReadBytes(-mountLen * 2);
        }

        int numEntries = br.ReadInt32();
        if (numEntries < 0 || numEntries > 5_000_000) throw new InvalidDataException("bad entry count");

        for (int i = 0; i < numEntries; i++)
        {
            int nameLen = br.ReadInt32();
            string name = "";
            if (nameLen > 0)
            {
                var nb = br.ReadBytes(nameLen);
                name = Encoding.ASCII.GetString(nb, 0, Math.Max(0, nameLen - 1)).Replace("\\", "/");
            }
            else if (nameLen < 0)
            {
                var nb = br.ReadBytes(-nameLen * 2);
                name = Encoding.Unicode.GetString(nb, 0, Math.Max(0, nb.Length - 2)).Replace("\0", "").Replace("\\", "/");
            }

            long offset = br.ReadInt64();
            long size = br.ReadInt64();
            long uncompressedSize = br.ReadInt64(); // v>=3
            br.ReadBytes(20); // hash
            int compressionMethodIdx = br.ReadInt32();

            if (compressionMethodIdx == 0)
            {
                entries.Add(new ContainerEntry { Path = name, Offset = offset, Size = size });
            }
            else
            {
                // compressed: skip compression blocks
                br.ReadBytes(1); // flags byte region start (v8+: flags u32? handle defensively)
                fs.Position -= 1;
                uint flags = br.ReadUInt32();
                uint blockSize = br.ReadUInt32();
                int numBlocks = br.ReadInt32();
                if (numBlocks > 0 && numBlocks < 100_000)
                    br.ReadBytes((int)(numBlocks * 16));
                br.ReadBytes(20); // block hash? (v8: last block hash) — approximate; entry kept with size
                entries.Add(new ContainerEntry { Path = name + " (compressed)", Offset = 0, Size = uncompressedSize });
            }
        }
        return entries;
    }

    public static byte[] Extract(string path, ContainerEntry e)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        fs.Position = e.Offset;
        var buf = new byte[e.Size];
        int total = 0;
        while (total < e.Size)
        {
            int r = fs.Read(buf, total, (int)e.Size - total);
            if (r <= 0) break;
            total += r;
        }
        return buf;
    }

    /// <summary>Sanitize a relative path for extraction (v1.0 fix: strip ../ and leading slashes).</summary>
    public static string SafeRelPath(string p)
    {
        p = p.Replace("\\", "/").Replace("../", "").Replace("..\\", "").Replace(":", "_").TrimEnd('\0');
        while (p.StartsWith("/")) p = p[1..];
        if (p.Length == 0) p = "unnamed";
        return p;
    }
}

public static class ContainerExtractor
{
    /// <summary>Extract every entry of a container into outDir. Returns extracted paths.</summary>
    public static List<string> ExtractAll(string containerPath, string outDir, Action<string>? log = null)
    {
        Directory.CreateDirectory(outDir);
        var extracted = new List<string>();
        var head = new byte[4];
        using (var fs = new FileStream(containerPath, FileMode.Open, FileAccess.Read, FileShare.Read))
            fs.Read(head, 0, 4);

        List<ContainerEntry> entries;
        bool isPck = GodotPck.LooksLikePck(head);
        bool isPak = !isPakCheck(head) && UnrealPak.LooksLikePak(containerPath);
        if (isPck)
        {
            log?.Invoke("Godot PCK detected");
            entries = GodotPck.Read(containerPath);
        }
        else if (isPak)
        {
            log?.Invoke("Unreal PAK detected");
            entries = UnrealPak.ReadIndex(containerPath);
        }
        else throw new InvalidDataException("unsupported container format");

        foreach (var e in entries)
        {
            if (e.Offset < 0 || e.Size <= 0) { log?.Invoke($"skip {e.Path} (compressed/empty)"); continue; }
            var rel = UnrealPak.SafeRelPath(e.Path);
            var dst = Path.Combine(outDir, rel);
            Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
            try
            {
                var data = isPck ? GodotPck.Extract(containerPath, e) : UnrealPak.Extract(containerPath, e);
                File.WriteAllBytes(dst, data);
                extracted.Add(dst);
            }
            catch (Exception ex)
            {
                log?.Invoke($"extract failed {e.Path}: {ex.Message}");
            }
        }
        return extracted;
    }

    private static bool isPakCheck(byte[] head) => GodotPck.LooksLikePck(head);
}
