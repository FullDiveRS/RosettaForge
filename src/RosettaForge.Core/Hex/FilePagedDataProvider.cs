namespace RosettaForge.Core.Hex;

/// <summary>
/// Bug #1 fix: paged, on-demand file access for the hex viewer.
/// Works on files of ANY size (reads 4 KiB pages from disk as needed) —
/// no more truncated dumps on big files.
/// </summary>
public sealed class FilePagedDataProvider : IDisposable
{
    public const int PageSize = 4096;
    private readonly FileStream _fs;
    private readonly byte[] _page = new byte[PageSize];
    private long _pageNo = -1;
    private readonly object _lock = new();
    private readonly Func<Stream>? _reopen;

    public string Path { get; }
    public long Length { get; }

    public FilePagedDataProvider(string path)
    {
        Path = path;
        _fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        Length = _fs.Length;
    }

    /// <summary>Wrap an in-memory buffer (used when the data comes from an archive entry).</summary>
    public FilePagedDataProvider(byte[] data, string name = "memory")
    {
        Path = name;
        Length = data.Length;
        _mem = data;
    }

    private readonly byte[]? _mem;

    /// <summary>Return exactly [offset, offset+count) bytes; zero-fills past EOF.</summary>
    public byte[] Read(long offset, int count)
    {
        if (count <= 0) return Array.Empty<byte>();
        var dst = new byte[count];
        if (_mem != null)
        {
            if (offset < 0 || offset >= _mem.Length) return dst;
            int n = (int)Math.Min(count, _mem.Length - offset);
            Array.Copy(_mem, offset, dst, 0, n);
            return dst;
        }
        lock (_lock)
        {
            if (offset < 0 || offset >= Length) return dst;
            _fs.Position = offset;
            int total = 0;
            while (total < count)
            {
                int r = _fs.Read(dst, total, count - total);
                if (r <= 0) break;
                total += r;
            }
            return dst;
        }
    }

    /// <summary>Read one page (may return fewer valid bytes near EOF; remainder is zero).</summary>
    public byte[] ReadPage(long pageNo)
    {
        lock (_lock)
        {
            if (_mem != null)
            {
                long start = pageNo * PageSize;
                var dst = new byte[PageSize];
                if (start < _mem.Length)
                    Array.Copy(_mem, start, dst, 0, Math.Min(PageSize, _mem.Length - start));
                return dst;
            }
            if (pageNo == _pageNo) return (byte[])_page.Clone();
            long off = pageNo * PageSize;
            if (off < 0 || off >= Length) return new byte[PageSize];
            Array.Clear(_page, 0, PageSize);
            _fs.Position = off;
            int total = 0;
            while (total < PageSize)
            {
                int r = _fs.Read(_page, total, PageSize - total);
                if (r <= 0) break;
                total += r;
            }
            _pageNo = pageNo;
            return (byte[])_page.Clone();
        }
    }

    public long PageCount => (Length + PageSize - 1) / PageSize;

    public void Dispose()
    {
        if (_mem == null) _fs.Dispose();
    }
}

public static class HexFormatter
{
    public const int RowBytes = 16;

    public static string ByteChar(byte b) => b >= 0x20 && b < 0x7F ? ((char)b).ToString() : ".";

    /// <summary>One classic hex row: "00000000  48 65 6C 6C 6F 20 57 6F 72 6C 64 21 00 00 00 00  |Hello World!....|"</summary>
    public static string FormatRow(long offset, byte[] data, int start, int count)
    {
        var hex = new System.Text.StringBuilder(64);
        var asc = new System.Text.StringBuilder(20);
        for (int i = 0; i < RowBytes; i++)
        {
            if (i == 8) hex.Append(' ');
            if (i < count) { hex.Append($"{data[start + i]:X2} "); asc.Append(ByteChar(data[start + i])); }
            else { hex.Append("   "); asc.Append(' '); }
        }
        return $"{offset:X12}  {hex}|{asc}|";
    }

    /// <summary>Full-file hex dump with paging — used by the CLI `hexdump` (no truncation of the FILE, only optional range limit).</summary>
    public static IEnumerable<string> DumpAll(FilePagedDataProvider p, long from = 0, long? to = null)
    {
        long end = Math.Min(to ?? long.MaxValue, p.Length);
        long off = Math.Max(0, from);
        var page = new byte[FilePagedDataProvider.PageSize];
        long curPage = -1;
        while (off < end)
        {
            long pg = off / FilePagedDataProvider.PageSize;
            if (pg != curPage) { page = p.ReadPage(pg); curPage = pg; }
            int inPage = (int)(off - pg * FilePagedDataProvider.PageSize);
            int count = (int)Math.Min(RowBytes, Math.Min(FilePagedDataProvider.PageSize - inPage, end - off));
            if (count <= 0) break;
            yield return FormatRow(off, page, inPage, count);
            off += count;
        }
    }
}
