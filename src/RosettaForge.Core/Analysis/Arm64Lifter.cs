using RosettaForge.Core.Disasm;
using RosettaForge.Core.Ir;

namespace RosettaForge.Core.Analysis;

/// <summary>Lifts ARM64 instructions into per-block IR statements + conditions.</summary>
public sealed class Arm64Lifter
{
    private readonly Dictionary<ulong, string> _names;
    private Dictionary<string, PExpr> _regs = new();
    private readonly Dictionary<long, string> _slots = new();
    private PExpr? _cmpLeft, _cmpRight;
    private bool _cmpValid, _cmpWasTest;
    private readonly HashSet<string> _usedRegs = new();
    private readonly List<PVarDecl> _locals = new();
    private long _spDelta;

    private static readonly string[] ArgRegs = { "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7" };

    public Arm64Lifter(Dictionary<ulong, string> names) { _names = names; }

    public List<PVarDecl> Locals => _locals;
    public IReadOnlyDictionary<int, List<PStmt>> BlockStmts => _blockStmts;
    private readonly Dictionary<int, List<PStmt>> _blockStmts = new();

    public void Lift(ControlFlowGraph cfg)
    {
        foreach (var b in cfg.Blocks)
        {
            _regs = new Dictionary<string, PExpr>();
            _cmpValid = false;
            var stmts = new List<PStmt>();
            foreach (var ins in b.Instructions) LiftOne(ins, stmts, b);
            if (b.IsRet)
            {
                _regs.TryGetValue("x0", out var rv);
                b.RetValue = rv ?? new PReg("x0", PType.U64);
            }
            _blockStmts[b.Id] = stmts;
        }
    }

    public List<PParam> BuildParams()
    {
        var list = new List<PParam>();
        int i = 0;
        foreach (var r in ArgRegs)
        {
            if (_usedRegs.Contains(r)) list.Add(new PParam($"arg{i}", PType.U64));
            i++;
        }
        return list;
    }

    // ------------------------------------------------------------------ helpers

    private static string Canon(string r)
    {
        if (r == "sp") return "sp";
        if (r == "xzr") return "xzr";
        if (r.StartsWith("w")) return "x" + r[1..];
        return r;
    }

    private PExpr RegExpr(string canon)
    {
        if (canon == "xzr") return new PConst(0, PType.U64);
        if (_regs.TryGetValue(canon, out var e)) return e;
        if (ArgRegs.Contains(canon)) _usedRegs.Add(canon);
        return new PReg(canon, canon == "sp" ? PType.UIntPtr : PType.U64);
    }

    private void SetReg(string canon, PExpr v, List<PStmt> s, string? op = null)
    {
        if (canon == "xzr" || canon == "sp" && op != null) { if (canon == "sp") s.Add(new PAssign(new PReg("sp", PType.UIntPtr), v, op)); return; }
        var tgt = new PReg(canon, canon == "sp" ? PType.UIntPtr : PType.U64);
        if (op != null && _regs.TryGetValue(canon, out var old))
        {
            s.Add(new PAssign(tgt, v, op));
            _regs[canon] = op switch
            {
                "+" => new PBin(PBinOp.Add, old, v),
                "-" => new PBin(PBinOp.Sub, old, v),
                "&" => new PBin(PBinOp.And, old, v),
                "|" => new PBin(PBinOp.Or, old, v),
                "^" => new PBin(PBinOp.Xor, old, v),
                "<<" => new PBin(PBinOp.Shl, old, v),
                ">>" => new PBin(PBinOp.Shr, old, v),
                _ => v
            };
        }
        else
        {
            s.Add(new PAssign(tgt, v));
            _regs[canon] = v;
        }
        if (canon != "sp") _cmpValid = false;
    }

    private sealed class MemOp
    {
        public string Base = "", Index = "";
        public int Scale = 1;
        public long Disp;
        public int Size = 8;
        public bool Post, Pre, Unscaled;
    }

    private static MemOp ParseMem(string text, int size)
    {
        var m = new MemOp { Size = size };
        int open = text.IndexOf('[');
        int close = text.IndexOf(']');
        if (open < 0 || close < 0) return m;
        var inner = text.Substring(open + 1, close - open - 1).Replace(" ", "");
        var rest = text[(close + 1)..].Replace(" ", "");
        if (rest.StartsWith(",")) // post-index: [sp], #0x10
        {
            m.Post = true;
            if (rest.Length > 1) m.Disp = ParseNum(rest[1..]);
        }
        else if (rest.EndsWith("!")) { m.Pre = true; m.Disp = 0; }

        var parts = inner.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        for (int i = 0; i < parts.Length; i++)
        {
            var p = parts[i];
            if (p.StartsWith("#")) { m.Disp += ParseNum(p[1..]); }
            else if (p.StartsWith("lsl")) { /* next part is the shift amount */ if (i + 1 < parts.Length) m.Scale = (int)ParseNum(parts[++i][1..]); }
            else if (i == 0) m.Base = Canon(p);
            else { m.Index = Canon(p); }
        }
        if (m.Pre && m.Disp == 0) m.Disp = rest.Length > 0 && rest != "!" ? ParseNum(rest.TrimEnd('!')) : 0;
        return m;
    }

    private static long ParseNum(string s)
    {
        s = s.Trim().Replace("#", "");
        bool neg = s.StartsWith("-");
        if (neg) s = s[1..];
        s = s.StartsWith("0x") ? s[2..] : s;
        long v = 0;
        foreach (var c in s)
            v = v * 16 + (c switch { >= '0' and <= '9' => c - '0', >= 'a' and <= 'f' => c - 'a' + 10, >= 'A' and <= 'F' => c - 'A' + 10, _ => 0 });
        return neg ? -v : v;
    }

    private PExpr AddrOf(MemOp m)
    {
        if (m.Base == "sp")
        {
            long slot = m.Disp - _spDelta;
            return SlotVar(slot, m.Size);
        }
        PExpr? e = null;
        if (m.Base.Length > 0 && m.Base != "xzr") e = RegExpr(m.Base);
        if (m.Index.Length > 0 && m.Index != "xzr")
        {
            var ie = RegExpr(m.Index);
            if (m.Scale > 1) ie = new PBin(PBinOp.Mul, ie, new PConst((ulong)m.Scale), PType.UIntPtr);
            e = e == null ? ie : new PBin(PBinOp.Add, e, ie, PType.UIntPtr);
        }
        if (m.Disp != 0)
            e = e == null ? new PConst((ulong)m.Disp, PType.UIntPtr)
                          : new PBin(PBinOp.Add, e!, new PConst((ulong)m.Disp, PType.UIntPtr), PType.UIntPtr);
        return e ?? new PConst(0);
    }

    private PExpr LoadExpr(MemOp m)
    {
        if (m.Base == "sp") return SlotVar(m.Disp - _spDelta, m.Size);
        var addr = AddrOf(m);
        if (addr is PConst c)
            return new PName(_names.TryGetValue(c.Value, out var nm) ? nm : $"data_{c.Value:X}", PType.IntOf(m.Size, false));
        if (addr is PBin b && b.Op == PBinOp.Add && b.Left is PReg && b.Right is PConst k)
            return new PDeref(new PMember(b.Left, "field_" + k.Value.ToString("X"), arrow: true) { Offset = (long)k.Value })
            { Type = PType.IntOf(m.Size, false) };
        return new PDeref(addr) { Type = PType.IntOf(m.Size, false) };
    }

    private PExpr StoreTarget(MemOp m) => LoadExpr(m);

    private PExpr SlotVar(long slot, int size)
    {
        if (!_slots.TryGetValue(slot, out var name))
        {
            name = $"local_{_slots.Count}";
            _slots[slot] = name;
            _locals.Add(new PVarDecl(name, PType.IntOf(size, true)));
        }
        return new PReg(name, PType.IntOf(size, true)) { IsStackVar = true, StackOffset = slot };
    }

    private static ulong ParseHexN(string s)
    {
        s = s.Trim().StartsWith("-") ? s.Trim()[1..] : s.Trim();
        s = s.StartsWith("0x") || s.StartsWith("0X") ? s[2..] : s;
        ulong v = 0;
        foreach (var c in s)
            v = v * 16 + (ulong)(c switch { >= '0' and <= '9' => c - '0', >= 'a' and <= 'f' => c - 'a' + 10, >= 'A' and <= 'F' => c - 'A' + 10, _ => 0 });
        return v;
    }

    // ------------------------------------------------------------------ cond

    private PExpr CondFromCc(string cc)
    {
        PExpr L() => _cmpLeft ?? new PName("$lhs");
        PExpr R() => _cmpRight ?? new PConst(0);
        return cc switch
        {
            "eq" => new PBin(PBinOp.Eq, L(), R(), PType.Bool),
            "ne" => new PBin(PBinOp.Ne, L(), R(), PType.Bool),
            "lt" => new PBin(PBinOp.Lt, L(), R(), PType.Bool),
            "le" => new PBin(PBinOp.Le, L(), R(), PType.Bool),
            "gt" => new PBin(PBinOp.Gt, L(), R(), PType.Bool),
            "ge" => new PBin(PBinOp.Ge, L(), R(), PType.Bool),
            "lo" or "cc" => new PBin(PBinOp.Lt, UCast(L()), UCast(R()), PType.Bool),
            "hs" or "cs" => new PBin(PBinOp.Ge, UCast(L()), UCast(R()), PType.Bool),
            "ls" => new PBin(PBinOp.Le, UCast(L()), UCast(R()), PType.Bool),
            "hi" => new PBin(PBinOp.Gt, UCast(L()), UCast(R()), PType.Bool),
            "mi" => new PBin(PBinOp.Lt, new PCast { Type = PType.I64, Operand = L() }, new PConst(0), PType.Bool),
            "pl" => new PBin(PBinOp.Ge, new PCast { Type = PType.I64, Operand = L() }, new PConst(0), PType.Bool),
            _ => new PName($"flag_{cc}", PType.Bool)
        };
    }

    private static PExpr UCast(PExpr e) => new PCast { Type = PType.U64, Operand = e };

    // ------------------------------------------------------------------ lift

    private void LiftOne(Instruction ins, List<PStmt> s, BasicBlock b)
    {
        var mn = ins.Mnemonic;
        var parts = ins.Operands.Length > 0
            ? ins.Operands.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            : Array.Empty<string>();
        string A(int i) => i < parts.Length ? parts[i] : "";

        switch (mn)
        {
            case "nop" or ".word":
                if (mn == ".word") s.Add(new PExprStmt(new PCall { CalleeName = "__asm__", Args = { new PConst(ins.Text) } }));
                break;

            case "mov":
            {
                var dst = Canon(A(0));
                if (A(1).StartsWith("#"))
                    SetReg(dst, new PConst(ParseHexN(A(1)), PType.U64), s);
                else
                {
                    var src = Canon(A(1));
                    SetReg(dst, RegExpr(src), s);
                }
                break;
            }

            case "movz":
            {
                var dst = Canon(A(0));
                ulong imm = ParseHexN(A(1));
                int shift = A(2).StartsWith("lsl") ? (int)ParseHexN(parts[3]) : 0;
                SetReg(dst, new PConst(imm << shift, PType.U64), s);
                break;
            }

            case "movn":
            {
                var dst = Canon(A(0));
                ulong imm = ParseHexN(A(1));
                int shift = parts.Length > 3 ? (int)ParseHexN(parts[3]) : 0;
                SetReg(dst, new PConst(~(imm << shift), PType.U64), s);
                break;
            }

            case "movk":
            {
                var dst = Canon(A(0));
                ulong imm = ParseHexN(A(1));
                int shift = parts.Length > 3 ? (int)ParseHexN(parts[3]) : 0;
                ulong mask = 0xFFFFUL << shift;
                if (_regs.TryGetValue(dst, out var cur) && cur is PConst c)
                    _regs[dst] = new PConst((c.Value & ~mask) | (imm << shift), PType.U64);
                else
                {
                    s.Add(new PExprStmt(new PCall { CalleeName = "__movk__", Args = { new PReg(dst), new PConst(imm << shift) }, Annotation = "keep-low-bits" }));
                }
                break;
            }

            case "add" or "sub":
            {
                var dst = Canon(A(0));
                string op = mn == "add" ? "+" : "-";
                if (A(2).StartsWith("#"))
                    SetReg(dst, new PConst(ParseHexN(A(2)), PType.U64), s, op);
                else
                {
                    var rhs = RegExpr(Canon(A(2)));
                    if (parts.Length > 3 && parts[3].StartsWith("lsl"))
                    {
                        int sh = (int)ParseHexN(parts[4]);
                        rhs = new PBin(PBinOp.Shl, rhs, new PConst((ulong)sh));
                    }
                    SetReg(dst, rhs, s, op);
                }
                if (dst == "sp") _spDelta = 0;
                // subs (s flag) tracked via cmp below
                break;
            }

            case "adds" or "subs":
            {
                var dst = Canon(A(0));
                PExpr l = RegExpr(Canon(A(1)));
                PExpr r = A(2).StartsWith("#") ? new PConst(ParseHexN(A(2)), PType.U64) : RegExpr(Canon(A(2)));
                if (dst != "xzr") SetReg(dst, r, s, mn == "adds" ? "+" : "-");
                _cmpLeft = l; _cmpRight = r; _cmpValid = true; _cmpWasTest = false;
                break;
            }

            case "cmp":
            {
                _cmpLeft = RegExpr(Canon(A(0)));
                _cmpRight = A(1).StartsWith("#") ? new PConst(ParseHexN(A(1)), PType.U64) : RegExpr(Canon(A(1)));
                _cmpValid = true; _cmpWasTest = false;
                break;
            }

            case "tst":
            {
                _cmpLeft = RegExpr(Canon(A(0)));
                _cmpRight = A(1).StartsWith("#") ? new PConst(ParseHexN(A(1)), PType.U64) : RegExpr(Canon(A(1)));
                _cmpValid = true; _cmpWasTest = true;
                break;
            }

            case "and" or "orr" or "eor" or "bic":
            {
                var dst = Canon(A(0));
                string op = mn switch { "and" => "&", "orr" => "|", "eor" => "^", _ => "&~" };
                PExpr rhs = A(2).StartsWith("#") ? new PConst(ParseHexN(A(2)), PType.U64) : RegExpr(Canon(A(2)));
                if (mn == "bic") rhs = new PUn("~", rhs);
                SetReg(dst, rhs, s, op);
                break;
            }

            case "ands":
            {
                var dst = Canon(A(0));
                PExpr l = RegExpr(Canon(A(1)));
                PExpr r = A(2).StartsWith("#") ? new PConst(ParseHexN(A(2)), PType.U64) : RegExpr(Canon(A(2)));
                if (dst != "xzr") SetReg(dst, r, s, "&");
                _cmpLeft = l; _cmpRight = r; _cmpValid = true; _cmpWasTest = true;
                break;
            }

            case "lsl" or "lsr" or "asr" or "ror":
            {
                var dst = Canon(A(0));
                if (A(2).StartsWith("#"))
                    SetReg(dst, new PConst(ParseHexN(A(2)), PType.U64), s, mn == "lsl" ? "<<" : ">>");
                else
                {
                    string regMn = mn switch { "lsl" => "lsl", "lsr" => "lsr", "asr" => "asr", _ => "ror" };
                    var v = new PCall { CalleeName = regMn, Args = { RegExpr(Canon(A(1))), RegExpr(Canon(A(2))) } };
                    SetReg(dst, v, s);
                }
                break;
            }

            case "mul" or "madd" or "msub" or "mneg":
            {
                var dst = Canon(A(0));
                var v = new PBin(PBinOp.Mul, RegExpr(Canon(A(1))), RegExpr(Canon(A(2))));
                if (mn == "madd" && parts.Length > 3) v = new PBin(PBinOp.Add, v, RegExpr(Canon(A(3))));
                if (mn == "msub" && parts.Length > 3) v = new PBin(PBinOp.Sub, v, RegExpr(Canon(A(3))));
                SetReg(dst, v, s);
                break;
            }

            case "sdiv" or "udiv":
            {
                var dst = Canon(A(0));
                var l = mn == "sdiv" ? new PCast { Type = PType.I64, Operand = RegExpr(Canon(A(1))) } : RegExpr(Canon(A(1)));
                var r = mn == "sdiv" ? new PCast { Type = PType.I64, Operand = RegExpr(Canon(A(2))) } : RegExpr(Canon(A(2)));
                SetReg(dst, new PBin(PBinOp.Div, l, r), s);
                break;
            }

            case "sxtw" or "sxth" or "sxtb":
            {
                var dst = Canon(A(0));
                int sz = mn == "sxtw" ? 4 : mn == "sxth" ? 2 : 1;
                var v = new PCast { Type = PType.IntOf(sz, true), Operand = RegExpr(Canon(A(1))) };
                SetReg(dst, new PCast { Type = PType.I64, Operand = v }, s);
                break;
            }

            case "uxtb" or "uxth":
            {
                var dst = Canon(A(0));
                int sz = mn == "uxtb" ? 1 : 2;
                SetReg(dst, new PBin(PBinOp.And, RegExpr(Canon(A(1))), new PConst(sz == 1 ? 0xFFUL : 0xFFFFUL)), s);
                break;
            }

            case "cset":
            {
                var dst = Canon(A(0));
                var cond = _cmpValid ? CondFromCc(A(1)) : new PName($"flag_{A(1)}", PType.Bool);
                SetReg(dst, new PTernary { Cond = cond, True = new PConst(1, PType.U64), False = new PConst(0, PType.U64) }, s);
                break;
            }

            case "csetm":
            {
                var dst = Canon(A(0));
                var cond = _cmpValid ? CondFromCc(A(1)) : new PName($"flag_{A(1)}", PType.Bool);
                SetReg(dst, new PTernary { Cond = cond, True = new PConst(~0UL, PType.U64), False = new PConst(0, PType.U64) }, s);
                break;
            }

            case "adrp" or "adr":
            {
                var dst = Canon(A(0));
                ulong target = 0;
                var ops = A(1);
                if (ops.StartsWith("0x")) ulong.TryParse(ops[2..], System.Globalization.NumberStyles.HexNumber, null, out target);
                SetReg(dst, new PConst(target, PType.UIntPtr), s);
                break;
            }

            case "ldr" or "ldur" or "ldrb" or "ldrh" or "ldrsw":
            {
                var dst = Canon(A(0));
                int size = mn.EndsWith("b") ? 1 : mn.EndsWith("h") ? 2 : mn == "ldrsw" ? 4 : 8;
                var m = ParseMem(ins.Operands[(ins.Operands.IndexOf(',') + 1)..], size);
                var val = LoadExpr(m);
                if (mn == "ldrsw") val = new PCast { Type = PType.I64, Operand = val };
                SetReg(dst, val, s);
                if (m.Post) _spDelta += 0;
                break;
            }

            case "str" or "stur" or "strb" or "strh":
            {
                var src = RegExpr(Canon(A(0)));
                int size = mn.EndsWith("b") ? 1 : mn.EndsWith("h") ? 2 : 8;
                var m = ParseMem(ins.Operands[(ins.Operands.IndexOf(',') + 1)..], size);
                s.Add(new PAssign(StoreTarget(m), src));
                _cmpValid = false;
                break;
            }

            case "ldp":
            {
                var d0 = Canon(A(0)); var d1 = Canon(A(1));
                var m = ParseMem(ins.Operands[(ins.Operands.IndexOf(',', ins.Operands.IndexOf(',') + 1) + 1)..], 8);
                SetReg(d0, LoadExpr(m), s);
                var m2 = new MemOp { Base = m.Base, Index = m.Index, Scale = m.Scale, Disp = m.Disp + 8, Size = 8 };
                SetReg(d1, LoadExpr(m2), s);
                break;
            }

            case "stp":
            {
                var s0 = RegExpr(Canon(A(0))); var s1 = RegExpr(Canon(A(1)));
                var m = ParseMem(ins.Operands[(ins.Operands.IndexOf(',', ins.Operands.IndexOf(',') + 1) + 1)..], 8);
                s.Add(new PAssign(StoreTarget(m), s0));
                var m2 = new MemOp { Base = m.Base, Index = m.Index, Scale = m.Scale, Disp = m.Disp + 8, Size = 8 };
                s.Add(new PAssign(StoreTarget(m2), s1));
                _cmpValid = false;
                break;
            }

            case "cbz" or "cbnz":
            {
                var r = RegExpr(Canon(A(0)));
                b.IsCond = true;
                b.Cond = new PBin(mn == "cbz" ? PBinOp.Eq : PBinOp.Ne, r, new PConst(0), PType.Bool);
                break;
            }

            case "tbz" or "tbnz":
            {
                var r = RegExpr(Canon(A(0)));
                int bit = (int)ParseHexN(A(1).Replace("#", ""));
                var and = new PBin(PBinOp.And, r, new PConst(1UL << bit));
                b.IsCond = true;
                b.Cond = new PBin(mn == "tbz" ? PBinOp.Eq : PBinOp.Ne, and, new PConst(0), PType.Bool);
                break;
            }

            case var _ when mn.StartsWith("b.") && mn.Length > 2:
            {
                b.IsCond = true;
                b.Cond = _cmpValid ? CondFromCc(mn[2..]) : new PName($"flag_{mn[2..]}", PType.Bool);
                break;
            }

            case "bl" or "blr":
            {
                var args = new List<PExpr>();
                foreach (var r in ArgRegs)
                {
                    if (_regs.TryGetValue(r, out var e)) args.Add(e);
                    else break;
                }
                PCall call;
                if (mn == "bl")
                {
                    var nm = _names.TryGetValue(ins.Target, out var n) ? n : $"sub_{ins.Target:X}";
                    call = new PCall { CalleeName = nm, CalleeAddress = ins.Target, Args = args };
                }
                else
                {
                    var t = RegExpr(Canon(A(0)));
                    call = new PCall { Indirect = true, Target = t, CalleeName = t is PName pn ? pn.Name : "", Args = args };
                }
                s.Add(new PExprStmt(call));
                _regs["x0"] = new PCall
                {
                    CalleeName = call.CalleeName, CalleeAddress = call.CalleeAddress,
                    Indirect = call.Indirect, Target = call.Target, ReturnType = PType.U64
                };
                for (int i = 1; i <= 18; i++) _regs.Remove($"x{i}");
                _cmpValid = false;
                break;
            }

            case "ret":
                break;

            case "svc" or "brk" or "br" or "hlt":
                if (mn == "br")
                {
                    // indirect tail-jump: leave to CFG (target register unknown)
                }
                else s.Add(new PExprStmt(new PCall { CalleeName = mn, Args = { new PConst(A(0)) } }));
                break;

            default:
                s.Add(new PExprStmt(new PCall { CalleeName = "__asm__", Args = { new PConst(ins.Text) } }));
                break;
        }
    }
}
