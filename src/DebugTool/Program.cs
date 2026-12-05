using System.Reflection;
var asm = Assembly.Load("Avalonia.Base");
foreach (var t in asm.GetExportedTypes())
    if (t.Name == "Orientation")
        Console.WriteLine($"{t.FullName} ns={t.Namespace}");
var asm2 = Assembly.Load("Avalonia.Controls");
foreach (var t in asm2.GetExportedTypes())
    if (t.Name == "Orientation")
        Console.WriteLine($"{t.FullName} ns={t.Namespace}");
