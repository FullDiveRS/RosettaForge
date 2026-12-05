using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace RosettaForge.Ui.Controls;

/// <summary>Read-only monospace code viewer (Bug #2 hardening: plain TextBox, no custom rendering).</summary>
public class CodeViewer : TextBox
{
    public static readonly FontFamily Mono = new("DejaVu Sans Mono, Consolas, Menlo, Courier New");

    public CodeViewer()
    {
        IsReadOnly = true;
        FontFamily = Mono;
        FontSize = 13;
        AcceptsReturn = true;
        TextWrapping = TextWrapping.NoWrap;
        MinHeight = 0;
    }
}
