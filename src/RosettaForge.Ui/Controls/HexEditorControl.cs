using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Layout;
using Avalonia.Input;
using Avalonia.Media;

using RosettaForge.Core.Hex;

namespace RosettaForge.Ui.Controls;

/// <summary>
/// Bug #1 fix: virtualized hex view over FilePagedDataProvider.
/// Renders ONLY the visible rows and reads pages on demand — files of any
/// size display completely (previously the dump was truncated).
/// </summary>
public class HexEditorControl : Control
{
    private const int RowBytes = 16;
    private const double RowHeight = 17;
    private const double FontSize = 12.5;

    private FilePagedDataProvider? _provider;
    private readonly ScrollBar _scroll;
    private double _firstRow;
    private long _byteOffset;
    private byte[] _page = Array.Empty<byte>();
    private long _pageNo = -1;

    private static readonly IBrush OffBrush = new SolidColorBrush(Color.FromRgb(120, 130, 145));
    private static readonly IBrush HexBrush = new SolidColorBrush(Color.FromRgb(30, 34, 40));
    private static readonly IBrush AsciiBrush = new SolidColorBrush(Color.FromRgb(70, 130, 90));
    private static readonly IBrush PanelBrush = new SolidColorBrush(Color.FromRgb(248, 249, 251));
    private static readonly IBrush CaretBrush = new SolidColorBrush(Color.FromRgb(70, 110, 200));
    private static readonly Typeface Mono = new("DejaVu Sans Mono, Consolas, Menlo, Courier New");

    public event Action<long>? ByteOffsetChanged;

    public HexEditorControl()
    {
        _scroll = new ScrollBar { Orientation = Avalonia.Layout.Orientation.Vertical, Minimum = 0, Maximum = 0, ViewportSize = 1 };
        _scroll.ValueChanged += (_, e) =>
        {
            _firstRow = Math.Max(0, e.NewValue);
            UpdateByteOffset();
            InvalidateVisual();
        };
        VisualChildren.Add(_scroll);
        LogicalChildren.Add(_scroll);
        Focusable = true;
        ClipToBounds = true;
    }

    public void Load(FilePagedDataProvider provider)
    {
        _provider = provider;
        _firstRow = 0; _byteOffset = 0; _pageNo = -1; _page = Array.Empty<byte>();
        UpdateScrollMax();
        InvalidateVisual();
    }

    public void Close()
    {
        _provider = null;
        InvalidateVisual();
    }

    private long TotalRows => _provider == null ? 0 : (_provider.Length + RowBytes - 1) / RowBytes;

    private void UpdateScrollMax()
    {
        var visible = Math.Max(1, (int)(Bounds.Height / RowHeight));
        _scroll.Maximum = Math.Max(0, TotalRows - visible);
        _scroll.ViewportSize = visible;
        _scroll.LargeChange = Math.Max(1, visible - 1);
    }

    private void UpdateByteOffset()
    {
        var old = _byteOffset;
        _byteOffset = (long)_firstRow * RowBytes;
        if (old != _byteOffset) ByteOffsetChanged?.Invoke(_byteOffset);
    }

    protected override void OnSizeChanged(SizeChangedEventArgs e)
    {
        base.OnSizeChanged(e);
        UpdateScrollMax();
        InvalidateVisual();
    }

    public void Goto(long offset)
    {
        if (_provider == null) return;
        long row = Math.Max(0, offset / RowBytes);
        var visible = Math.Max(1, (int)(Bounds.Height / RowHeight));
        _firstRow = Math.Max(0, row - visible / 3);
        _scroll.Value = _firstRow;
        _byteOffset = row * RowBytes;
        ByteOffsetChanged?.Invoke(_byteOffset);
        InvalidateVisual();
    }

    protected override void OnPointerWheelChanged(PointerWheelEventArgs e)
    {
        if (_provider == null) return;
        var visible = Math.Max(1, (int)(Bounds.Height / RowHeight));
        double rows = e.Delta.Y * 3;
        _firstRow = Math.Clamp(_firstRow - rows, 0, Math.Max(0, TotalRows - visible));
        _scroll.Value = _firstRow;
        UpdateByteOffset();
        InvalidateVisual();
        e.Handled = true;
    }

    public override void Render(DrawingContext ctx)
    {
        ctx.FillRectangle(PanelBrush, Bounds);
        if (_provider == null)
        {
            Draw(ctx, "Open a file to inspect it in the hex editor.", 8, 8, OffBrush);
            return;
        }

        UpdateScrollMax();
        int visible = (int)(Bounds.Height / RowHeight) + 1;
        double leftW = Bounds.Width - _scroll.Width - 4;

        for (int r = 0; r < visible; r++)
        {
            long row = (long)_firstRow + r;
            long off = row * RowBytes;
            if (off >= _provider.Length) break;

            int inPage = (int)(off % FilePagedDataProvider.PageSize);
            long pg = off / FilePagedDataProvider.PageSize;
            if (pg != _pageNo) { _page = _provider.ReadPage(pg); _pageNo = pg; }
            int count = (int)Math.Min(RowBytes, _provider.Length - off);

            double y = r * RowHeight + 4;
            Draw(ctx, $"{off:X12}  ", 8, y, OffBrush);

            double x = 8 + 13 * FontSize * 0.62;
            for (int i = 0; i < RowBytes; i++)
            {
                if (i == 8) x += FontSize * 0.6;
                if (i < count)
                {
                    bool caret = off + i == _byteOffset;
                    if (caret) ctx.FillRectangle(CaretBrush, new Rect(x - 2, y - 2, FontSize * 0.75 + 2, RowHeight));
                    Draw(ctx, $"{_page[inPage + i]:X2}", x, y, caret ? Brushes.White : HexBrush);
                }
                x += FontSize * 0.82;
            }

            double ax = x + FontSize;
            for (int i = 0; i < count; i++)
            {
                byte b = _page[inPage + i];
                char c = b >= 0x20 && b < 0x7F ? (char)b : '.';
                Draw(ctx, c.ToString(), ax, y, AsciiBrush);
                ax += FontSize * 0.62;
            }
        }
    }

    private void Draw(DrawingContext ctx, string text, double x, double y, IBrush brush)
    {
        var ft = new FormattedText(text, CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
            Mono, FontSize, brush);
        ctx.DrawText(ft, new Point(x, y));
    }

}
