using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace RosettaForge.Ui.Controls;

/// <summary>Simple bar chart of per-block Shannon entropy (0..8 bits/byte).</summary>
public class EntropyChart : Control
{
    private double[] _values = Array.Empty<double>();
    private string[] _labels = Array.Empty<string>();

    private static readonly Typeface Sans = new("Inter, Segoe UI, DejaVu Sans");
    private static readonly IBrush BarBrush = new SolidColorBrush(Color.FromRgb(70, 130, 200));
    private static readonly IBrush HighBrush = new SolidColorBrush(Color.FromRgb(210, 100, 70));
    private static readonly IBrush GridBrush = new SolidColorBrush(Color.FromRgb(225, 228, 233));
    private static readonly IBrush TextBrush = new SolidColorBrush(Color.FromRgb(90, 96, 106));

    public void SetData(double[] values, string[] labels)
    {
        _values = values;
        _labels = labels;
        InvalidateVisual();
    }

    public override void Render(DrawingContext ctx)
    {
        ctx.FillRectangle(new SolidColorBrush(Colors.White), Bounds);
        if (_values.Length == 0)
        {
            DrawText(ctx, "No entropy data — load a file first.", 8, 8, TextBrush);
            return;
        }

        int n = _values.Length;
        double padL = 8, padB = 26, padT = 8;
        double w = Bounds.Width - padL * 2;
        double h = Bounds.Height - padB - padT;

        // gridlines at 0..8
        for (int g = 0; g <= 8; g++)
        {
            double y = padT + h * (1 - g / 8.0);
            ctx.DrawLine(new Pen(GridBrush, 1), new Point(padL, y), new Point(padL + w, y));
            DrawText(ctx, g.ToString(), 2, y - 6, TextBrush);
        }

        double bw = Math.Max(2, w / n - 2);
        for (int i = 0; i < n; i++)
        {
            double v = Math.Clamp(_values[i], 0, 8);
            double bh = h * v / 8;
            double x = padL + i * (w / n);
            ctx.FillRectangle(v > 7.2 ? HighBrush : BarBrush, new Rect(x, padT + h - bh, bw, bh));

            if (n <= 24 && i < _labels.Length)
            {
                var ft = new FormattedText(_labels[i], CultureInfo.InvariantCulture, FlowDirection.LeftToRight,
                    Sans, 9.5, TextBrush);
                ctx.DrawText(ft, new Point(x - 2, padT + h + 6));
            }
        }
    }

    private void DrawText(DrawingContext ctx, string t, double x, double y, IBrush b)
    {
        var ft = new FormattedText(t, CultureInfo.InvariantCulture, FlowDirection.LeftToRight, Sans, 9.5, b);
        ctx.DrawText(ft, new Point(x, y));
    }

}
