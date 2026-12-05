using System.Text;

namespace RosettaForge.Core.Ir;

// ---------------------------------------------------------------- expressions

public abstract class PExpr
{
    public PType? Type;

    public IEnumerable<PExpr> Children
    {
        get
        {
            switch (this)
            {
                case PBin b: yield return b.Left; yield return b.Right; break;
                case PUn u: yield return u.Operand; break;
                case PCall c:
                    if (c.Target != null) yield return c.Target;
                    foreach (var a in c.Args) yield return a;
                    break;
                case PIndex i: yield return i.Base; yield return i.Index; break;
                case PMember m: yield return m.Target; break;
                case PTernary t: yield return t.Cond; yield return t.True; yield return t.False; break;
                case PCast c: if (c.Operand != null) yield return c.Operand; break;
                case PAddrOf a: yield return a.Operand; break;
                case PDeref d: yield return d.Operand; break;
            }
        }
    }

    public IEnumerable<PExpr> SelfAndChildren()
    {
        yield return this;
        foreach (var c in Children)
            foreach (var x in c.SelfAndChildren())
                yield return x;
    }
}

public sealed class PConst : PExpr
{
    public bool IsString;
    public string Text = "";
    public ulong Value;
    public PConst() { }
    public PConst(ulong v, PType? t = null) { Value = v; Type = t; }
    public PConst(string s) { IsString = true; Text = s; Type = PType.Str; }
    public override string ToString() => IsString ? $"\"{Text}\"" : $"0x{Value:X}";
}

public sealed class PName : PExpr
{
    public string Name = "";
    public PName() { }
    public PName(string n, PType? t = null) { Name = n; Type = t; }
}

/// <summary>A register or synthesized stack variable. Named later by the naming pass.</summary>
public sealed class PReg : PExpr
{
    public string Reg = "";
    public bool IsParam;
    public bool IsStackVar;
    public long StackOffset;
    public PReg() { }
    public PReg(string r, PType? t = null) { Reg = r; Type = t; }
}

public enum PBinOp { Add, Sub, Mul, Div, Mod, And, Or, Xor, Shl, Shr, Sar, Eq, Ne, Lt, Le, Gt, Ge, LAnd, LOr }

public sealed class PBin : PExpr
{
    public PBinOp Op;
    public PExpr Left, Right;
    public PBin(PBinOp op, PExpr l, PExpr r, PType? t = null) { Op = op; Left = l; Right = r; Type = t; }
}

public sealed class PUn : PExpr
{
    public string Op = "-";
    public PExpr Operand;
    public PUn(string op, PExpr e) { Op = op; Operand = e; }
}

public sealed class PCall : PExpr
{
    public PExpr? Target;          // null => indirect call via CalleeName
    public string CalleeName = ""; // symbolic name when known
    public ulong CalleeAddress;    // 0 when unknown
    public bool Indirect;
    public List<PExpr> Args = new();
    public string? Annotation;     // trailing comment e.g. "/* int3 */"
    public PType? ReturnType;
}

public sealed class PIndex : PExpr
{
    public PExpr Base, Index;
    public int ElemSize = 1;
    public PIndex() { }
    public PIndex(PExpr b, PExpr i, int elemSize = 1) { Base = b; Index = i; ElemSize = elemSize; }
}

public sealed class PMember : PExpr
{
    public PExpr Target;
    public string Field = "";
    public bool Arrow; // -> vs .
    public long Offset;
    public PMember() { }
    public PMember(PExpr target, string field, bool arrow = false) { Target = target; Field = field; Arrow = arrow; }
}

public sealed class PTernary : PExpr
{
    public PExpr Cond, True, False;
}

public sealed class PCast : PExpr
{
    public PExpr? Operand;
    public PCast() { }
}

public sealed class PAddrOf : PExpr { public PExpr Operand; public PAddrOf(PExpr e) { Operand = e; } }
public sealed class PDeref : PExpr { public PExpr Operand; public PDeref(PExpr e) { Operand = e; } }

// ----------------------------------------------------------------- statements

public abstract class PStmt { }

public sealed class PExprStmt : PStmt { public PExpr Expr; public PExprStmt(PExpr e) { Expr = e; } }

public sealed class PVarDecl : PStmt
{
    public string Name = "";
    public PType Type = PType.Unknown;
    public PExpr? Init;
    public bool IsParam;
    public PVarDecl() { }
    public PVarDecl(string n, PType t, PExpr? init = null) { Name = n; Type = t; Init = init; }
}

/// <summary>Op == null for plain assignment; else compound suffix without '=' (e.g. "+", "&amp;").</summary>
public sealed class PAssign : PStmt
{
    public PExpr Target;
    public PExpr Value;
    public string? Op;
    public PAssign(PExpr t, PExpr v, string? op = null) { Target = t; Value = v; Op = op; }
}

public sealed class PIf : PStmt
{
    public PExpr Cond;
    public List<PStmt> Then = new();
    public List<PStmt>? Else; // null when absent
    public PIf(PExpr cond) { Cond = cond; }
    public PIf(PExpr cond, List<PStmt> then, List<PStmt>? else_ = null) { Cond = cond; Then = then; Else = else_; }
}

public sealed class PWhile : PStmt
{
    public PExpr Cond;
    public List<PStmt> Body = new();
    public bool DoWhile;
    public bool Infinite;
    public PWhile() { }
}

public sealed class PFor : PStmt
{
    public PStmt? Init;
    public PExpr? Cond;
    public PExpr? Step;
    public List<PStmt> Body = new();
}

public sealed class PReturn : PStmt { public PExpr? Value; public PReturn() { } public PReturn(PExpr? v) { Value = v; } }
public sealed class PBreak : PStmt { }
public sealed class PContinue : PStmt { }
public sealed class PGoto : PStmt { public string Label = ""; public PGoto() { } public PGoto(string l) { Label = l; } }
public sealed class PLabel : PStmt { public string Name = ""; public PLabel() { } public PLabel(string n) { Name = n; } }
public sealed class PComment : PStmt { public string Text = ""; public bool Banner; public PComment() { } public PComment(string t, bool banner = false) { Text = t; Banner = banner; } }
public sealed class PBlock : PStmt { public List<PStmt> Stmts = new(); }
public sealed class PAsmBlock : PStmt { public List<string> Lines = new(); }

public sealed class PSwitch : PStmt
{
    public PExpr Subject;
    public List<(PConst Key, List<PStmt> Body)> Arms = new();
    public List<PStmt>? Default;
}
