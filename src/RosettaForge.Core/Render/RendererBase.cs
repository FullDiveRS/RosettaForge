using System.Text;
using RosettaForge.Core.Ir;

namespace RosettaForge.Core.Render;

public sealed record RenderOptions(bool IncludeBanner = true);

public abstract class LanguageRenderer
{
    public abstract string Id { get; }
    public abstract string DisplayName { get; }
    public abstract string FileExtension { get; }

    public abstract string Render(PFunction fn, RenderOptions opt);
}

/// <summary>
/// Shared renderer engine: full IR walking with per-language hooks.
/// Defaults produce C-like output; subclasses override syntax knobs.
/// </summary>
public abstract class RendererBase : LanguageRenderer
{
    protected readonly StringBuilder _sb = new();
    protected int _ind;
    protected PFunction _fn = new();
    protected RenderOptions _opt = new();

    // ---------------------------------------------------------------- hooks

    protected virtual string Comment(string t) => "// " + t;
    protected virtual string LineEnd => ";";
    protected virtual string IfOpen(string cond) => $"if ({cond}) {{";
    protected virtual string ElseIfOpen(string cond) => $"}} else if ({cond}) {{";
    protected virtual string ElseOpen => "} else {";
    protected virtual string BlockEnd => "}";
    protected virtual string WhileOpen(string cond) => $"while ({cond}) {{";
    protected virtual string InfiniteOpen => "while (true) {";
    protected virtual bool HasDoWhile => true;
    protected virtual string ForOpen(PStmt? init, PExpr? cond, PExpr? step) =>
        $"for ({StmtInline(init)} {Expr(cond ?? new PConst(1))}; {Expr(step ?? new PConst(1))}) {{";
    protected virtual bool HasFor => true;
    protected virtual string Ternary(PExpr cond, PExpr a, PExpr b) => $"({Expr(cond)} ? {Expr(a)} : {Expr(b)})";
    protected virtual string Not => "!";
    protected virtual string AndOp => "&&";
    protected virtual string OrOp => "||";
    protected virtual string NullLit => "NULL";
    protected virtual string TrueLit => "true";
    protected virtual string FalseLit => "false";
    protected virtual string TypeOf(PType t) => CType(t);
    protected virtual string Cast(string type, PExpr e) => $"({type})({Expr(e, 0)})";
    protected virtual string MemberAccess(PExpr target, string field, bool arrow) =>
        $"{Expr(target, 16)}{(arrow ? "->" : ".")}{field}";
    protected virtual string AddrOf(PExpr e) => $"&({Expr(e, 16)})";
    protected virtual string Deref(PExpr e) => $"*({Expr(e, 15)})";
    protected virtual string ArrayIndex(PExpr b, PExpr i, int elemSize) => $"{Expr(b, 16)}[{Expr(i)}]";
    protected virtual string Call(PCall c)
    {
        var args = string.Join(", ", c.Args.Select(a => Expr(a)));
        var name = c.Indirect && c.Target != null ? $"(*{Expr(c.Target, 15)})" : c.CalleeName;
        var s = $"{name}({args})";
        if (c.Annotation != null) s += $" /* {c.Annotation} */";
        return s;
    }
    protected virtual string DeclLine(string name, PType t, PExpr? init)
    {
        if (t.Kind == PTypeKind.Unknown) return $"{name} = {Expr(init ?? new PConst(0))}{LineEnd}";
        return $"{TypeOf(t)} {name} = {Expr(init ?? DefaultOf(t))}{LineEnd}";
    }
    protected virtual string Signature(PFunction fn)
    {
        var ps = string.Join(", ", fn.Params.Select(p => $"{TypeOf(p.Type)} {p.Name}"));
        return $"{TypeOf(fn.ReturnType)} {fn.Name}({ps})";
    }
    protected virtual bool DeclaresLocals => true;
    protected virtual string StringLit(string s) => $"\"{Escape(s)}\"";
    protected virtual string IntLit(ulong v)
    {
        if (v > 0x100000000UL || (v > 9 && v < 0x100000000UL && LooksAddressy(v)))
            return $"0x{v:X}";
        return v.ToString();
    }
    private static bool LooksAddressy(ulong v) => v >= 0x10000;
    protected virtual string LabelStmt(string l) => $"{l}:";
    protected virtual string GotoStmt(string l) => $"goto {l}{LineEnd}";

    protected virtual string Escape(string s)
    {
        var sb = new StringBuilder();
        foreach (var c in s)
        {
            switch (c)
            {
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                case '"': sb.Append("\\\""); break;
                case '\\': sb.Append("\\\\"); break;
                default:
                    if (c < 0x20 || c > 0x7E) sb.Append($"\\x{(int)c:X2}");
                    else sb.Append(c);
                    break;
            }
        }
        return sb.ToString();
    }

    protected static PExpr DefaultOf(PType t) =>
        t.Kind == PTypeKind.Bool ? new PConst(0, PType.Bool) : new PConst(0, t);

    protected static string CType(PType t) => t.Kind switch
    {
        PTypeKind.Void => "void",
        PTypeKind.Bool => "bool",
        PTypeKind.I8 => "int8_t",
        PTypeKind.I16 => "int16_t",
        PTypeKind.I32 => "int32_t",
        PTypeKind.I64 => "int64_t",
        PTypeKind.U8 => "uint8_t",
        PTypeKind.U16 => "uint16_t",
        PTypeKind.U32 => "uint32_t",
        PTypeKind.U64 => "uint64_t",
        PTypeKind.F32 => "float",
        PTypeKind.F64 => "double",
        PTypeKind.Str => "char*",
        PTypeKind.Ptr => (t.Pointee == null || t.Pointee.Kind == PTypeKind.Unknown || t.Pointee.Kind == PTypeKind.Void ? "void" : CType(t.Pointee)) + "*",
        _ => "void*"
    };

    // ---------------------------------------------------------------- engine

    public override string Render(PFunction fn, RenderOptions opt)
    {
        _fn = fn;
        _opt = opt;
        _sb.Clear();
        _ind = 0;

        if (opt.IncludeBanner)
        {
            W(Comment($"0x{fn.Address:X}  ({fn.CallingConvention})"));
            W(Signature(fn));
            W(BlockEndOnly());
        }
        else
        {
            W(Signature(fn));
            W(BlockEndOnly());
        }

        _ind++;
        if (DeclaresLocals && fn.Locals.Count > 0)
        {
            foreach (var l in fn.Locals)
            {
                if (l.Type.Kind == PTypeKind.Unknown) continue;
                W(DeclLine(l.Name, l.Type, null));
            }
        }
        foreach (var st in fn.Body) Stmt(st);
        _ind--;
        if (UsesCloseBrace) W(FunctionEnd);

        return _sb.ToString();
    }

    protected virtual string BlockEndOnly() => "{";
    protected virtual bool UsesCloseBrace => true;
    protected virtual string FunctionEnd => "}";

    protected void W(string s)
    {
        if (string.IsNullOrEmpty(s)) { _sb.AppendLine(); return; }
        _sb.Append(' ', _ind * 4).AppendLine(s);
    }

    // ---------------------------------------------------------------- statements

    protected virtual void Stmt(PStmt st)
    {
        switch (st)
        {
            case PComment c:
                if (c.Banner) W(Comment(new string('-', Math.Max(8, Math.Min(64, c.Text.Length + 4)))));
                W(Comment(c.Text));
                break;

            case PVarDecl v: W(DeclLine(v.Name, v.Type, v.Init)); break;

            case PAssign a:
            {
                var t = Expr(a.Target, 0);
                var v = Expr(a.Value, a.Op != null ? 1 : 0);
                if (a.Op == null) W($"{t} = {v}{LineEnd}");
                else if (SupportsCompound) W($"{t} {a.Op}= {v}{LineEnd}");
                else W($"{t} = {Expr(a.Target, 0)} {a.Op} {v}{LineEnd}");
                break;
            }

            case PExprStmt e:
                var x = Expr(e.Expr, 0);
                if (x.Length > 0) W(x + LineEnd);
                break;

            case PReturn r:
                W(r.Value == null ? $"return{Semi}" : $"return {Expr(r.Value)}{Semi}");
                break;

            case PBreak: W($"break{Semi}"); break;
            case PContinue: W($"continue{Semi}"); break;

            case PLabel l: W(LabelStmt(l.Name)); break;
            case PGoto g: W(GotoStmt(g.Label)); break;

            case PIf i:
            {
                var cond = Expr(i.Cond, 0);
                W(IfOpen(cond));
                _ind++;
                foreach (var s2 in i.Then) Stmt(s2);
                _ind--;
                if (i.Else != null)
                {
                    if (i.Else.Count == 1 && i.Else[0] is PIf elseIf)
                    {
                        // collapse to else-if
                        var cond2 = Expr(elseIf.Cond, 0);
                        W(ElseIfOpen(cond2));
                        _ind++;
                        foreach (var s2 in elseIf.Then) Stmt(s2);
                        _ind--;
                        EmitElseTail(elseIf.Else);
                    }
                    else
                    {
                        W(ElseOpen);
                        _ind++;
                        foreach (var s2 in i.Else) Stmt(s2);
                        _ind--;
                        W(IfBlockEnd);
                    }
                }
                else
                {
                    W(IfBlockEnd);
                }
                break;
            }

            case PWhile w:
            {
                if (w.DoWhile && HasDoWhile)
                {
                    W("do {");
                    _ind++;
                    foreach (var s2 in w.Body) Stmt(s2);
                    _ind--;
                    W($"}} while ({(w.Infinite ? TrueLit : Expr(w.Cond, 0))}){LineEnd}");
                }
                else if (w.DoWhile)
                {
                    // lower do-while: loop with exit check at end
                    W(InfiniteOpen);
                    _ind++;
                    foreach (var s2 in w.Body) Stmt(s2);
                    if (!w.Infinite)
                    {
                        var neg = new PUn(Not, w.Cond);
                        W(IfOpen(Expr(neg, 0)));
                        _ind++;
                        W($"break{Semi}");
                        _ind--;
                        W(IfBlockEnd);
                    }
                    _ind--;
                    W(WhileBlockEnd);
                }
                else
                {
                    W(w.Infinite ? InfiniteOpen : WhileOpen(Expr(w.Cond, 0)));
                    _ind++;
                    foreach (var s2 in w.Body) Stmt(s2);
                    _ind--;
                    W(WhileBlockEnd);
                }
                break;
            }

            case PFor f:
            {
                if (HasFor)
                {
                    W(ForOpen(f.Init, f.Cond, f.Step));
                    _ind++;
                    foreach (var s2 in f.Body) Stmt(s2);
                    _ind--;
                    W(WhileBlockEnd);
                }
                else
                {
                    if (f.Init != null) InlineTop(f.Init);
                    W(WhileOpen(Expr(f.Cond ?? new PConst(1), 0)));
                    _ind++;
                    foreach (var s2 in f.Body) Stmt(s2);
                    if (f.Step != null) W(Expr(f.Step, 0) + LineEnd);
                    _ind--;
                    W(WhileBlockEnd);
                }
                break;
            }

            case PSwitch sw:
            {
                if (HasSwitch)
                {
                    W($"switch ({Expr(sw.Subject, 0)}) {{");
                    _ind++;
                    foreach (var (key, body) in sw.Arms)
                    {
                        W($"case {(key.IsString ? StringLit(key.Text) : IntLit(key.Value))}:");
                        _ind++;
                        foreach (var s2 in body) Stmt(s2);
                        W($"break{Semi}");
                        _ind--;
                    }
                    if (sw.Default != null)
                    {
                        W("default:");
                        _ind++;
                        foreach (var s2 in sw.Default) Stmt(s2);
                        W($"break{Semi}");
                        _ind--;
                    }
                    _ind--;
                    W(BlockEnd);
                }
                else
                {
                    // lower to if/else chain
                    var clauses = new List<(PExpr cond, List<PStmt> body)>();
                    foreach (var (key, body) in sw.Arms)
                        clauses.Add((new PBin(PBinOp.Eq, sw.Subject, key, PType.Bool), body));
                    EmitIfChain(clauses, sw.Default);
                }
                break;
            }

            case PBlock bl:
                foreach (var s2 in bl.Stmts) Stmt(s2);
                break;

            case PAsmBlock ab:
                W(Comment("asm {"));
                _ind++;
                foreach (var l in ab.Lines) W(Comment(l));
                _ind--;
                W(Comment("}"));
                break;

            default:
                break;
        }
    }

    private void EmitElseTail(List<PStmt>? els)
    {
        if (els == null) { W(IfBlockEnd); return; }
        if (els.Count == 1 && els[0] is PIf nextIf)
        {
            W(ElseIfOpen(Expr(nextIf.Cond, 0)));
            _ind++;
            foreach (var s2 in nextIf.Then) Stmt(s2);
            _ind--;
            EmitElseTail(nextIf.Else);
        }
        else
        {
            W(ElseOpen);
            _ind++;
            foreach (var s2 in els) Stmt(s2);
            _ind--;
            W(IfBlockEnd);
        }
    }

    private void EmitIfChain(List<(PExpr cond, List<PStmt> body)> clauses, List<PStmt>? dflt)
    {
        for (int i = 0; i < clauses.Count; i++)
        {
            bool last = i == clauses.Count - 1 && dflt == null;
            if (i == 0) W(IfOpen(Expr(clauses[i].cond, 0)));
            else W(ElseIfOpen(Expr(clauses[i].cond, 0)));
            _ind++;
            foreach (var s2 in clauses[i].body) Stmt(s2);
            _ind--;
            if (last) W(IfBlockEnd);
        }
        if (dflt != null)
        {
            W(ElseOpen);
            _ind++;
            foreach (var s2 in dflt) Stmt(s2);
            _ind--;
            W(IfBlockEnd);
        }
    }

    private void InlineTop(PStmt init)
    {
        if (init is PVarDecl v) W(DeclLine(v.Name, v.Type, v.Init));
        else if (init is PExprStmt e) W(Expr(e.Expr, 0) + LineEnd);
    }

    protected virtual bool SupportsCompound => true;
    protected virtual bool HasSwitch => true;
    protected virtual string Semi => LineEnd;
    protected virtual string IfBlockEnd => BlockEnd;
    protected virtual string WhileBlockEnd => BlockEnd;

    // ---------------------------------------------------------------- expressions

    protected virtual string Expr(PExpr e, int parentPrec = 0)
    {
        switch (e)
        {
            case PConst c:
                if (c.IsString) return StringLit(c.Text);
                if (c.Type?.Kind == PTypeKind.Bool) return c.Value != 0 ? TrueLit : FalseLit;
                return IntLit(c.Value);

            case PName n: return SanitizeName(n.Name);
            case PReg r: return SanitizeName(r.Reg);

            case PBin b:
            {
                int prec = PrecOf(b.Op);
                var l = Expr(b.Left, prec);
                var r = Expr(b.Right, prec + 1);
                string op = b.Op switch
                {
                    PBinOp.Add => "+", PBinOp.Sub => "-", PBinOp.Mul => "*", PBinOp.Div => "/",
                    PBinOp.Mod => "%", PBinOp.And => "&", PBinOp.Or => "|", PBinOp.Xor => "^",
                    PBinOp.Shl => "<<", PBinOp.Shr => ">>", PBinOp.Sar => ">>",
                    PBinOp.Eq => "==", PBinOp.Ne => "!=",
                    PBinOp.Lt => "<", PBinOp.Le => "<=", PBinOp.Gt => ">", PBinOp.Ge => ">=",
                    PBinOp.LAnd => AndOp, PBinOp.LOr => OrOp,
                    _ => "?"
                };
                var s = $"{l} {op} {r}";
                return prec < parentPrec ? $"({s})" : s;
            }

            case PUn u:
            {
                string op = u.Op switch { "-" => "-", "~" => "~", "!" => Not, _ => u.Op };
                var s = $"{op}{Expr(u.Operand, 15)}";
                return 15 < parentPrec ? $"({s})" : s;
            }

            case PCall c: return Call(c);

            case PIndex i: return ArrayIndex(i.Base, i.Index, i.ElemSize);

            case PMember m: return MemberAccess(m.Target, m.Field, m.Arrow);

            case PTernary t:
            {
                var s = Ternary(t.Cond, t.True, t.False);
                return 2 < parentPrec ? $"({s})" : s;
            }

            case PCast c:
            {
                var t = c.Type ?? PType.Unknown;
                return Cast(TypeOf(t), c.Operand ?? new PConst(0));
            }

            case PAddrOf a: return AddrOf(a.Operand);
            case PDeref d: return Deref(d.Operand);

            default:
                return "??";
        }
    }

    protected virtual string SanitizeName(string n)
    {
        if (string.IsNullOrEmpty(n)) return "v";
        var sb = new StringBuilder();
        foreach (var c in n)
        {
            if (char.IsLetterOrDigit(c) || c == '_') sb.Append(c);
            else sb.Append('_');
        }
        var s = sb.ToString();
        if (s.Length == 0 || char.IsDigit(s[0])) s = "v_" + s;
        return s;
    }

    protected static int PrecOf(PBinOp op) => op switch
    {
        PBinOp.LOr => 1,
        PBinOp.LAnd => 2,
        PBinOp.Or => 3,
        PBinOp.Xor => 4,
        PBinOp.And => 5,
        PBinOp.Eq or PBinOp.Ne => 6,
        PBinOp.Lt or PBinOp.Le or PBinOp.Gt or PBinOp.Ge => 7,
        PBinOp.Shl or PBinOp.Shr or PBinOp.Sar => 8,
        PBinOp.Add or PBinOp.Sub => 9,
        _ => 10
    };

    protected string StmtInline(PStmt? s)
    {
        if (s is PVarDecl v) return $"{TypeOf(v.Type)} {v.Name} = {Expr(v.Init ?? DefaultOf(v.Type))}";
        if (s is PExprStmt p) return Expr(p.Expr);
        return "";
    }
}
