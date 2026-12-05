using System.Text;
using RosettaForge.Core.Ir;

namespace RosettaForge.Core.Render;

// ================================================================ Pseudo-C

public sealed class PseudoCRenderer : RendererBase
{
    public override string Id => "pseudoc";
    public override string DisplayName => "Pseudo-C";
    public override string FileExtension => "c";
    protected override string NullLit => "NULL";
}

// ================================================================ C

public class CRenderer : RendererBase
{
    public override string Id => "c";
    public override string DisplayName => "C";
    public override string FileExtension => "c";
    protected override string NullLit => "NULL";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{TypeOf(p.Type)} {p.Name}"));
        return $"{TypeOf(fn.ReturnType)} {fn.Name}({ps})";
    }
}

// ================================================================ C++

public sealed class CppRenderer : CRenderer
{
    public override string Id => "cpp";
    public override string DisplayName => "C++";
    public override string FileExtension => "cpp";
}

// ================================================================ C#

public sealed class CSharpRenderer : RendererBase
{
    public override string Id => "csharp";
    public override string DisplayName => "C#";
    public override string FileExtension => "cs";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "void",
        PTypeKind.Bool => "bool",
        PTypeKind.I8 => "sbyte", PTypeKind.I16 => "short", PTypeKind.I32 => "int", PTypeKind.I64 => "long",
        PTypeKind.U8 => "byte", PTypeKind.U16 => "ushort", PTypeKind.U32 => "uint", PTypeKind.U64 => "ulong",
        PTypeKind.F32 => "float", PTypeKind.F64 => "double",
        PTypeKind.Str => "string",
        PTypeKind.Ptr => (t.Pointee == null ? "void" : TypeOf(t.Pointee)) + "*",
        _ => "object"
    };
    protected override string Cast(string type, PExpr e) => $"({type})({Expr(e, 0)})";
    protected override string NullLit => "null";
    protected override string AddrOf(PExpr e) => $"&({Expr(e, 16)})";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{TypeOf(p.Type)} {p.Name}"));
        var mod = fn.CallingConvention == "cil" ? "public static " : "public static unsafe ";
        return $"{mod}{TypeOf(fn.ReturnType)} {fn.Name}({ps})";
    }
    protected override string Deref(PExpr e) => $"*({Expr(e, 15)})";
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
}

// ================================================================ Python

public sealed class PythonRenderer : RendererBase
{
    public override string Id => "python";
    public override string DisplayName => "Python";
    public override string FileExtension => "py";
    protected override string LineEnd => "";
    protected override string IfOpen(string cond) => $"if {cond}:";
    protected override string ElseIfOpen(string cond) => $"elif {cond}:";
    protected override string ElseOpen => "else:";
    protected override string BlockEnd => "";
    protected override bool UsesCloseBrace => false;
    protected override string WhileOpen(string cond) => $"while {cond}:";
    protected override string InfiniteOpen => "while True:";
    protected override bool HasDoWhile => false;
    protected override bool HasFor => false;
    protected override string Not => "not ";
    protected override string AndOp => "and";
    protected override string OrOp => "or";
    protected override string NullLit => "None";
    protected override string BlockEndOnly() => "";
    protected override string Ternary(PExpr cond, PExpr a, PExpr b) => $"({Expr(a)} if {Expr(cond)} else {Expr(b)})";
    protected override bool DeclaresLocals => false;
    protected override string DeclLine(string name, PType t, PExpr? init) => $"{SanitizeName(name)} = {Expr(init ?? new PConst(0))}";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => SanitizeName(p.Name)));
        return $"def {SanitizeName(fn.Name)}({ps}):";
    }
    protected override string Cast(string type, PExpr e) => Expr(e, 0);
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => $"id({Expr(e, 16)})";
    protected override string Deref(PExpr e) => $"{Expr(e, 15)}.contents";
}

// ================================================================ Rust

public sealed class RustRenderer : RendererBase
{
    public override string Id => "rust";
    public override string DisplayName => "Rust";
    public override string FileExtension => "rs";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "()",
        PTypeKind.Bool => "bool",
        PTypeKind.I8 => "i8", PTypeKind.I16 => "i16", PTypeKind.I32 => "i32", PTypeKind.I64 => "i64",
        PTypeKind.U8 => "u8", PTypeKind.U16 => "u16", PTypeKind.U32 => "u32", PTypeKind.U64 => "u64",
        PTypeKind.F32 => "f32", PTypeKind.F64 => "f64",
        PTypeKind.Str => "&str",
        PTypeKind.Ptr => t.Pointee == null ? "*mut ()" : $"*mut {TypeOf(t.Pointee)}",
        _ => "u64"
    };
    protected override string DeclLine(string name, PType t, PExpr? init)
    {
        var ty = t.Kind == PTypeKind.Unknown ? "" : $": {TypeOf(t)}";
        return $"let mut {SanitizeName(name)}{ty} = {Expr(init ?? new PConst(0))};";
    }
    protected override string Cast(string type, PExpr e) => $"({Expr(e, 0)}) as {type}";
    protected override string NullLit => "null_mut()";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{SanitizeName(p.Name)}: {TypeOf(p.Type)}"));
        var ret = fn.ReturnType.Kind == PTypeKind.Void ? "" : $" -> {TypeOf(fn.ReturnType)}";
        return $"fn {SanitizeName(fn.Name)}({ps}){ret} {{";
    }
    protected override string AddrOf(PExpr e) => $"&mut {Expr(e, 16)}";
    protected override string Deref(PExpr e) => $"unsafe {{ *{Expr(e, 15)} }}";
    protected override string GotoStmt(string l) => Comment($"goto {l}");
    protected override string LabelStmt(string l) => Comment($"label {l}");
    protected override string BlockEndOnly() => "{";
}

// ================================================================ JavaScript

public sealed class JavaScriptRenderer : RendererBase
{
    public override string Id => "javascript";
    public override string DisplayName => "JavaScript";
    public override string FileExtension => "js";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Str => "string",
        PTypeKind.Bool => "boolean",
        PTypeKind.F32 or PTypeKind.F64 => "number",
        PTypeKind.Void => "void",
        _ => "number"
    };
    protected override string DeclLine(string name, PType t, PExpr? init) => $"let {SanitizeName(name)} = {Expr(init ?? new PConst(0))};";
    protected override string Cast(string type, PExpr e) => Expr(e, 0);
    protected override string NullLit => "null";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => SanitizeName(p.Name)));
        return $"function {SanitizeName(fn.Name)}({ps}) {{";
    }
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
    protected override string ForOpen(PStmt? init, PExpr? cond, PExpr? step) =>
        $"for (let {StmtInline(init)}; {Expr(cond ?? new PConst(1))}; {Expr(step ?? new PConst(1))}) {{";
    protected override bool DeclaresLocals => false;
}

// ================================================================ Lua

public sealed class LuaRenderer : RendererBase
{
    public override string Id => "lua";
    public override string DisplayName => "Lua";
    public override string FileExtension => "lua";
    protected override string Comment(string t) => "-- " + t;
    protected override string BlockEndOnly() => "";
    protected override string LineEnd => "";
    protected override string IfOpen(string cond) => $"if {cond} then";
    protected override string ElseIfOpen(string cond) => $"elseif {cond} then";
    protected override string ElseOpen => "else";
    protected override string BlockEnd => "end";
    protected override bool UsesCloseBrace => false;
    protected override string WhileOpen(string cond) => $"while {cond} do";
    protected override string InfiniteOpen => "while true do";
    protected override bool HasDoWhile => false;
    protected override bool HasFor => false;
    protected override bool HasSwitch => false;
    protected override bool SupportsCompound => false;
    protected override string Not => "not ";
    protected override string AndOp => "and";
    protected override string OrOp => "or";
    protected override string NullLit => "nil";
    protected override bool DeclaresLocals => false;
    protected override string DeclLine(string name, PType t, PExpr? init) => $"local {SanitizeName(name)} = {Expr(init ?? new PConst(0))}";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => SanitizeName(p.Name)));
        return $"function {SanitizeName(fn.Name)}({ps})";
    }
    protected override string Ternary(PExpr cond, PExpr a, PExpr b) =>
        $"(function() if {Expr(cond)} then return {Expr(a)} else return {Expr(b)} end end)()";
    protected override string Cast(string type, PExpr e) => Expr(e, 0);
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
}

// ================================================================ Java

public sealed class JavaRenderer : RendererBase
{
    public override string Id => "java";
    public override string DisplayName => "Java";
    public override string FileExtension => "java";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "void",
        PTypeKind.Bool => "boolean",
        PTypeKind.I8 => "byte", PTypeKind.I16 => "short", PTypeKind.I32 => "int", PTypeKind.I64 => "long",
        PTypeKind.U8 => "byte", PTypeKind.U16 => "short", PTypeKind.U32 => "int", PTypeKind.U64 => "long",
        PTypeKind.F32 => "float", PTypeKind.F64 => "double",
        PTypeKind.Str => "String",
        _ => "Object"
    };
    protected override string DeclLine(string name, PType t, PExpr? init) =>
        $"{TypeOf(t)} {SanitizeName(name)} = {Expr(init ?? new PConst(0))};";
    protected override string Cast(string type, PExpr e) => $"({type})({Expr(e, 0)})";
    protected override string NullLit => "null";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{TypeOf(p.Type)} {p.Name}"));
        return $"public static {TypeOf(fn.ReturnType)} {SanitizeName(fn.Name)}({ps}) {{";
    }
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
}

// ================================================================ Ruby

public sealed class RubyRenderer : RendererBase
{
    public override string Id => "ruby";
    public override string DisplayName => "Ruby";
    public override string FileExtension => "rb";
    protected override string Comment(string t) => "# " + t;
    protected override string LineEnd => "";
    protected override string BlockEndOnly() => "";
    protected override string IfOpen(string cond) => $"if {cond}";
    protected override string ElseIfOpen(string cond) => $"elsif {cond}";
    protected override string ElseOpen => "else";
    protected override string BlockEnd => "end";
    protected override bool UsesCloseBrace => false;
    protected override string WhileOpen(string cond) => $"while {cond}";
    protected override string InfiniteOpen => "loop do";
    protected override bool HasDoWhile => false;
    protected override bool HasFor => false;
    protected override bool HasSwitch => false;
    protected override string Not => "!";
    protected override string NullLit => "nil";
    protected override bool DeclaresLocals => false;
    protected override string DeclLine(string name, PType t, PExpr? init) => $"{SanitizeName(name)} = {Expr(init ?? new PConst(0))}";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => SanitizeName(p.Name)));
        return $"def {SanitizeName(fn.Name)}({ps})";
    }
    protected override string Ternary(PExpr cond, PExpr a, PExpr b) => $"({Expr(cond)} ? {Expr(a)} : {Expr(b)})";
    protected override string Cast(string type, PExpr e) => Expr(e, 0);
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
}

// ================================================================ Go

public sealed class GoRenderer : RendererBase
{
    public override string Id => "go";
    public override string DisplayName => "Go";
    public override string FileExtension => "go";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "",
        PTypeKind.Bool => "bool",
        PTypeKind.I8 => "int8", PTypeKind.I16 => "int16", PTypeKind.I32 => "int32", PTypeKind.I64 => "int64",
        PTypeKind.U8 => "uint8", PTypeKind.U16 => "uint16", PTypeKind.U32 => "uint32", PTypeKind.U64 => "uint64",
        PTypeKind.F32 => "float32", PTypeKind.F64 => "float64",
        PTypeKind.Str => "string",
        PTypeKind.Ptr => "*" + (t.Pointee == null ? "byte" : TypeOf(t.Pointee)),
        _ => "uint64"
    };
    protected override string DeclLine(string name, PType t, PExpr? init) =>
        $"{SanitizeName(name)} := {Expr(init ?? new PConst(0))}";
    protected override string Cast(string type, PExpr e) => $"{type}({Expr(e, 0)})";
    protected override string NullLit => "nil";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{SanitizeName(p.Name)} {TypeOf(p.Type)}"));
        var ret = fn.ReturnType.Kind == PTypeKind.Void ? "" : " " + TypeOf(fn.ReturnType);
        return $"func {SanitizeName(fn.Name)}({ps}){ret} {{";
    }
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => $"&{Expr(e, 16)}";
    protected override string Deref(PExpr e) => $"*{Expr(e, 15)}";
    protected override string LabelStmt(string l) => $"{l}:";
    protected override string GotoStmt(string l) => $"goto {l}";
}

// ================================================================ F#

public sealed class FSharpRenderer : RendererBase
{
    public override string Id => "fsharp";
    public override string DisplayName => "F#";
    public override string FileExtension => "fs";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "unit",
        PTypeKind.Bool => "bool",
        PTypeKind.I8 => "sbyte", PTypeKind.I16 => "int16", PTypeKind.I32 => "int32", PTypeKind.I64 => "int64",
        PTypeKind.U8 => "byte", PTypeKind.U16 => "uint16", PTypeKind.U32 => "uint32", PTypeKind.U64 => "uint64",
        PTypeKind.F32 => "single", PTypeKind.F64 => "double",
        PTypeKind.Str => "string",
        _ => "obj"
    };
    protected override string DeclLine(string name, PType t, PExpr? init) =>
        $"let mutable {SanitizeName(name)} = {Expr(init ?? new PConst(0))}";
    protected override string Cast(string type, PExpr e) => $"({Expr(e, 0)} :> {type})";
    protected override string NullLit => "null";
    protected override string Not => "not ";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(" ", fn.Params.Select(p => $"({SanitizeName(p.Name)}: {TypeOf(p.Type)})"));
        var ret = fn.ReturnType.Kind == PTypeKind.Void ? "" : $" : {TypeOf(fn.ReturnType)}";
        return $"let {SanitizeName(fn.Name)} {ps}{ret} =";
    }
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
    protected override bool HasSwitch => false;
}

// ================================================================ Kotlin

public sealed class KotlinRenderer : RendererBase
{
    public override string Id => "kotlin";
    public override string DisplayName => "Kotlin";
    public override string FileExtension => "kt";
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "Unit",
        PTypeKind.Bool => "Boolean",
        PTypeKind.I8 => "Byte", PTypeKind.I16 => "Short", PTypeKind.I32 => "Int", PTypeKind.I64 => "Long",
        PTypeKind.U8 => "UByte", PTypeKind.U16 => "UShort", PTypeKind.U32 => "UInt", PTypeKind.U64 => "ULong",
        PTypeKind.F32 => "Float", PTypeKind.F64 => "Double",
        PTypeKind.Str => "String",
        _ => "Any"
    };
    protected override string DeclLine(string name, PType t, PExpr? init) =>
        $"var {SanitizeName(name)} = {Expr(init ?? new PConst(0))}";
    protected override string Cast(string type, PExpr e) => $"({Expr(e, 0)}).to{type}()";
    protected override string NullLit => "null";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{SanitizeName(p.Name)}: {TypeOf(p.Type)}"));
        var ret = fn.ReturnType.Kind == PTypeKind.Void ? "" : $": {TypeOf(fn.ReturnType)}";
        return $"fun {SanitizeName(fn.Name)}({ps}){ret} {{";
    }
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
}

// ================================================================ Visual Basic

public sealed class VbRenderer : RendererBase
{
    public override string Id => "vb";
    public override string DisplayName => "Visual Basic";
    public override string FileExtension => "vb";
    protected override string Comment(string t) => "' " + t;
    protected override string TypeOf(PType t) => t.Kind switch
    {
        PTypeKind.Void => "Void",
        PTypeKind.Bool => "Boolean",
        PTypeKind.I8 => "SByte", PTypeKind.I16 => "Short", PTypeKind.I32 => "Integer", PTypeKind.I64 => "Long",
        PTypeKind.U8 => "Byte", PTypeKind.U16 => "UShort", PTypeKind.U32 => "UInteger", PTypeKind.U64 => "ULong",
        PTypeKind.F32 => "Single", PTypeKind.F64 => "Double",
        PTypeKind.Str => "String",
        _ => "Object"
    };
    protected override string IfOpen(string cond) => $"If {cond} Then";
    protected override string ElseIfOpen(string cond) => $"ElseIf {cond} Then";
    protected override string ElseOpen => "Else";
    protected override string BlockEnd => "End If";
    protected override string WhileOpen(string cond) => $"While {cond}";
    protected override string InfiniteOpen => "While True";
    protected override string BlockEndOnly() => "";
    protected override bool HasDoWhile => false;
    protected override bool HasFor => false;
    protected override bool HasSwitch => false;
    protected override string Not => "Not ";
    protected override string AndOp => "AndAlso";
    protected override string OrOp => "OrElse";
    protected override string NullLit => "Nothing";
    protected override string Ternary(PExpr cond, PExpr a, PExpr b) => $"IIf({Expr(cond)}, {Expr(a)}, {Expr(b)})";
    protected override string DeclLine(string name, PType t, PExpr? init) =>
        $"Dim {SanitizeName(name)} As {TypeOf(t)} = {Expr(init ?? new PConst(0))}";
    protected override string Cast(string type, PExpr e) => $"CType({Expr(e, 0)}, {type})";
    protected override string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{SanitizeName(p.Name)} As {TypeOf(p.Type)}"));
        return $"Public Shared Function {SanitizeName(fn.Name)}({ps}) As {TypeOf(fn.ReturnType)}";
    }
    protected override string FunctionEnd => "End Function";
    protected override string IfBlockEnd => "End If";
    protected override string WhileBlockEnd => "End While";
    protected override string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}.{field}";
    protected override string AddrOf(PExpr e) => Expr(e, 16);
    protected override string Deref(PExpr e) => Expr(e, 15);
    protected override string LabelStmt(string l) => $"{l}:";
    protected override string GotoStmt(string l) => $"GoTo {l}";
}

// ================================================================ registry

public static class LanguageRegistry
{
    public static readonly List<LanguageRenderer> All = new()
    {
        new PseudoCRenderer(),
        new CSharpRenderer(),
        new CppRenderer(),
        new CRenderer(),
        new PythonRenderer(),
        new RustRenderer(),
        new JavaScriptRenderer(),
        new LuaRenderer(),
        new JavaRenderer(),
        new RubyRenderer(),
        new GoRenderer(),
        new FSharpRenderer(),
        new KotlinRenderer(),
        new VbRenderer()
    };

    public static LanguageRenderer? Get(string id) =>
        All.FirstOrDefault(r => string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase));

    public static LanguageRenderer PseudoC => All[0];
}
