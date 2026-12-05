using RosettaForge.Core.Disasm;
using RosettaForge.Core.Ir;

namespace RosettaForge.Core.Analysis;

/// <summary>Lifts x86/x64 instructions into per-block IR statements + conditions.</summary>
public sealed class X86Lifter
{
    private readonly bool _64;
    private readonly bool _windows; // calling convention
    private readonly Dictionary<ulong, string> _names;

    // per-function state
    private Dictionary<string, PExpr> _regs = new();
    private readonly Dictionary<long, string> _slots = new(); // stack slot -> local name
    private PExpr? _cmpLeft, _cmpRight;
    private bool _cmpValid, _cmpWasTest;
    private int _cmpSize = 8;
    private int _tmpCounter;
    private readonly HashSet<string> _defined = new();
    private readonly List<PVarDecl> _locals = new();
    private int _rspDelta;

    private static readonly string[] WinArgs = { "rcx", "rdx", "r8", "r9" };
    private static readonly string[] SysVArgs = { "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
    private string[] ArgRegs => _windows ? WinArgs : SysVArgs;

    public List<PVarDecl> Locals => _locals;

    public X86Lifter(bool is64, bool windows, Dictionary<ulong, string> names)
    {
        _64 = is64;
        _windows = windows;
        _names = names;
    }

    public void Lift(ControlFlowGraph cfg)
    {
        foreach (var b in cfg.Blocks)
        {
            _regs = new Dictionary<string, PExpr>();
            _cmpValid = false;
            _rspDelta = 0;
            var stmts = new List<PStmt>();

            foreach (var ins in b.Instructions)
            {
                LiftOne(ins, stmts, b);
            }

            if (b.IsRet)
            {
                _regs.TryGetValue("rax", out var rv);
                b.RetValue = rv ?? new PReg("rax", _64 ? PType.U64 : PType.U32);
            }
            _blockStmts[b.Id] = stmts;
        }
    }

    private readonly Dictionary<int, List<PStmt>> _blockStmts = new();
    public IReadOnlyDictionary<int, List<PStmt>> BlockStmts => _blockStmts;

    // ------------------------------------------------------------------ operands

    private sealed class Op
    {
        public string Kind = "";      // reg / mem / imm
        public string Reg = "";
        public int RegSize;
        public string Base = "", Index = "";
        public int Scale = 1;
        public long Disp;
        public int MemSize;
        public ulong Imm;
        public bool IsRip;
        public bool IsStackBase;      // rsp/rbp
    }

    private static Op ParseOp(string text)
    {
        var o = new Op();
        text = (text ?? "").Trim();
        if (text.Length == 0)
        {
            // defensive: missing/implicit operand (e.g. one-operand shift, imul) — never crash
            o.Kind = "imm";
            o.Imm = 0;
            return o;
        }
        if (text.StartsWith("0x") || text.StartsWith("-0x"))
        {
            o.Kind = "imm";
            o.Imm = ParseHex(text);
            return o;
        }
        if (text.EndsWith(" ptr"))
        {
            // fallthrough handled below (size + [..])
        }
        int brack = text.IndexOf('[');
        if (brack >= 0)
        {
            o.Kind = "mem";
            var sizePart = text.Substring(0, brack).Trim();
            // segment overrides look like "qword ptr fs:" / "byte ptr ds:" — match on the size word
            o.MemSize = sizePart.Contains("xmmword") ? 16
                      : sizePart.Contains("tbyte") ? 10
                      : sizePart.Contains("fword") ? 6
                      : sizePart.Contains("qword") ? 8
                      : sizePart.Contains("dword") ? 4
                      : sizePart.Contains("word") ? 2
                      : sizePart.Contains("byte") ? 1
                      : 4;
            int close = text.IndexOf(']');
            if (close < 0) close = text.Length; // tolerate malformed operand text
            var inner = text.Substring(brack + 1, Math.Max(close - brack - 1, 0)).Replace(" ", "");
            long sign = 1;
            var parts = new List<string>();
            var cur = "";
            for (int i = 0; i < inner.Length; i++)
            {
                char c = inner[i];
                if (c == '+' || c == '-')
                {
                    if (cur.Length > 0) { parts.Add(sign > 0 ? cur : "-" + cur); cur = ""; }
                    sign = c == '-' ? -1 : 1;
                }
                else cur += c;
            }
            if (cur.Length > 0) parts.Add(sign > 0 ? cur : "-" + cur);

            foreach (var p in parts)
            {
                if (p.StartsWith("-0x") || p.StartsWith("0x"))
                {
                    long v = (long)ParseHex(p);
                    o.Disp += v;
                }
                else if (p.Contains('*'))
                {
                    var sp = p.Split('*');
                    o.Index = Canonical(sp[0]);
                    o.Scale = sp[1] == "1" ? 1 : sp[1] == "2" ? 2 : sp[1] == "4" ? 4 : 8;
                    if (sp[1] != "1" && sp[1] != "2" && sp[1] != "4" && sp[1] != "8") o.Scale = 1;
                }
                else
                {
                    var r = Canonical(p);
                    if (r == "rip") o.IsRip = true;
                    else { o.Base = r; o.IsStackBase = r is "rsp" or "rbp"; }
                }
            }
            return o;
        }
        // register or bare number
        if (char.IsDigit(text[0])) { o.Kind = "imm"; o.Imm = ParseHex(text); return o; }
        o.Kind = "reg";
        (o.Reg, o.RegSize) = RegInfo(text);
        return o;
    }

    private static ulong ParseHex(string s)
    {
        s = s.Trim();
        bool neg = s.StartsWith("-");
        if (neg) s = s[1..];
        s = s.StartsWith("0x") || s.StartsWith("0X") ? s[2..] : s;
        ulong v = 0;
        foreach (var c in s)
        {
            v = v * 16 + (ulong)(c switch { >= '0' and <= '9' => c - '0', >= 'a' and <= 'f' => c - 'a' + 10, >= 'A' and <= 'F' => c - 'A' + 10, _ => 0 });
        }
        return neg ? ~v + 1 : v;
    }

    private static (string, int) RegInfo(string r)
    {
        if (r.StartsWith("r") && r.Length > 1 && char.IsDigit(r[1]) && (r.EndsWith("d") || r.EndsWith("w") || r.EndsWith("b") || char.IsDigit(r[^1])))
        {
            if (r.Length == 2 || (r.Length == 3 && char.IsDigit(r[2]))) return (r, 8);      // r8..r15
            if (r.EndsWith("d")) return ("r" + r[1..^1], 4);
            if (r.EndsWith("w")) return ("r" + r[1..^1], 2);
            if (r.EndsWith("b")) return ("r" + r[1..^1], 1);
        }
        if (r.StartsWith("xmm")) return (r, 16);
        if (r.StartsWith("e")) return ("r" + r[1..], 4);
        if (r.Length == 2 && r[1] == 'x') return ("r" + r[0] + "x", 2);
        if (r.Length == 2 && (r[1] == 'l' || r[1] == 'h')) return ("r" + r[0] + "x", 1);
        if (r is "spl" or "bpl" or "sil" or "dil") return ("r" + r[0] + "x", 1);
        if (r is "rsp" or "rbp" or "rsi" or "rdi") return (r, 8);
        return (r, 8);
    }

    private static string Canonical(string r)
    {
        if (r.StartsWith("xmm")) return r;
        var (c, _) = RegInfo(r);
        return c;
    }

    private int SizeOfReg(string canon)
    {
        if (_64 && (canon.StartsWith("r") && canon.Length > 1 && char.IsDigit(canon[1]))) return 8;
        return canon switch
        {
            "rax" or "rcx" or "rdx" or "rbx" or "rsp" or "rbp" or "rsi" or "rdi" => _64 ? 8 : 4,
            "eax" or "ecx" or "edx" or "ebx" or "esp" or "ebp" or "esi" or "edi" => 4,
            _ => 4
        };
    }

    // ------------------------------------------------------------------ helpers

    private PExpr RegExpr(string canon, int size)
    {
        if (_regs.TryGetValue(canon, out var e))
        {
            if (size == SizeOfReg(canon) || size >= 4 && SizeOfReg(canon) >= 4) return e;
            // partial register read of a cached wider value
            return Trunc(e, size);
        }
        if (ArgRegs.Contains(canon)) _usedRegs.Add(canon); // read of incoming param value
        return new PReg(canon, PType.IntOf(size, canon != "rsp" && canon != "rbp"));
    }

    private static PExpr Trunc(PExpr e, int size)
    {
        ulong mask = size switch { 1 => 0xFF, 2 => 0xFFFF, 4 => 0xFFFFFFFF, _ => ulong.MaxValue };
        if (mask == ulong.MaxValue) return e;
        return new PBin(PBinOp.And, e, new PConst(mask, PType.IntOf(size, false)), PType.IntOf(size, false));
    }

    private void SetReg(string canon, PExpr value, int size, List<PStmt> stmts, string? assignOp = null)
    {
        if (assignOp != null && _regs.TryGetValue(canon, out var old))
        {
            stmts.Add(new PAssign(RegTarget(canon, size), value, assignOp));
            _regs[canon] = Combine(old, value, assignOp);
        }
        else
        {
            var tgt = RegTarget(canon, size);
            stmts.Add(new PAssign(tgt, value));
            _regs[canon] = value;
        }
        _defined.Add(canon);
        if (canon != "rsp" && canon != "rbp") _cmpValid = false;
    }

    private PExpr RegTarget(string canon, int size)
    {
        var type = PType.IntOf(size, true);
        return new PReg(canon, type);
    }

    private static PExpr Combine(PExpr old, PExpr v, string op) => op switch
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

    private PExpr SlotVar(long slot, int size)
    {
        if (!_slots.TryGetValue(slot, out var name))
        {
            name = $"local_{_slots.Count}";
            _slots[slot] = name;
            _locals.Add(new PVarDecl(name, PType.IntOf(size, true)));
        }
        var reg = new PReg(name, PType.IntOf(size, true)) { IsStackVar = true, StackOffset = slot };
        var existing = _locals.FirstOrDefault(l => l.Name == name);
        if (existing != null && existing.Type.Size < size) existing.Type = PType.IntOf(size, true);
        return reg;
    }

    private PExpr AddrExpr(Op o)
    {
        if (o.IsRip) return new PConst(unchecked((ulong)o.Disp), PType.UIntPtr);
        PExpr? e = null;
        if (o.Base.Length > 0) e = RegExpr(o.Base, 8);
        if (o.Index.Length > 0)
        {
            var ie = RegExpr(o.Index, 8);
            if (o.Scale != 1) ie = new PBin(PBinOp.Mul, ie, new PConst((ulong)o.Scale), PType.UIntPtr);
            e = e == null ? ie : new PBin(PBinOp.Add, e, ie, PType.UIntPtr);
        }
        if (o.Disp != 0) e = e == null ? new PConst((ulong)o.Disp, PType.UIntPtr) : new PBin(PBinOp.Add, e, new PConst((ulong)o.Disp, PType.UIntPtr), PType.UIntPtr);
        return e ?? new PConst(0);
    }

    private PExpr LoadExpr(Op o)
    {
        if (o.IsStackBase && !o.IsRip)
        {
            long slot = o.Base == "rsp" ? o.Disp - _rspDelta : o.Disp;
            return SlotVar(slot, Math.Max(o.MemSize, 1));
        }
        if (o.IsRip)
        {
            ulong va = (ulong)o.Disp;
            return new PName(_names.TryGetValue(va, out var nm) ? nm : $"data_{va:X}", PType.IntOf(Math.Max(o.MemSize, 1), false));
        }
        var addr = AddrExpr(o);
        // global absolute
        if (addr is PConst c) return new PName(_names.TryGetValue(c.Value, out var nm) ? nm : $"data_{c.Value:X}");
        // struct-ish [reg + disp]
        if (addr is PBin bin && bin.Op == PBinOp.Add && bin.Left is PReg && bin.Right is PConst)
        {
            var fld = new PMember(bin.Left, "field_" + ((PConst)bin.Right).Value.ToString("X"), arrow: true)
            { Offset = (long)((PConst)bin.Right).Value };
            return o.MemSize > 0 ? new PDeref(fld) { Type = PType.IntOf(o.MemSize, false) } : new PDeref(fld);
        }
        // array-ish [base + index*scale]
        if (addr is PBin b2 && b2.Op == PBinOp.Add && b2.Left is PReg && b2.Right is PBin mul && mul.Op == PBinOp.Mul)
            return new PIndex(b2.Left, mul.Left, o.MemSize <= 0 ? 4 : o.MemSize) { Type = PType.IntOf(Math.Max(o.MemSize, 4), false) };
        return new PDeref(addr) { Type = PType.IntOf(Math.Max(o.MemSize, 1), false) };
    }

    private PExpr OpExpr(string text, int hintSize)
    {
        var o = ParseOp(text);
        return o.Kind switch
        {
            "imm" => new PConst(o.Imm, PType.IntOf(hintSize, false)),
            "reg" => RegExpr(o.Reg, Math.Max(o.RegSize, 1)),
            _ => LoadExpr(o)
        };
    }

    private static PExpr UCast(PExpr e, int size)
        => new PCast { Type = PType.IntOf(size, false), Operand = e };

    // ------------------------------------------------------------------ condition codes

    private PExpr CondFromCc(string cc)
    {
        int signBitMask = _cmpSize >= 8 ? unchecked((int)0x80000000) : _cmpSize == 4 ? unchecked((int)0x80000000) : _cmpSize == 2 ? 0x8000 : 0x80;
        PExpr L() => _cmpLeft ?? new PName("$lhs");
        PExpr R() => _cmpRight ?? new PConst(0);
        return cc switch
        {
            "e" => new PBin(PBinOp.Eq, L(), R(), PType.Bool),
            "ne" => new PBin(PBinOp.Ne, L(), R(), PType.Bool),
            "b" or "c" or "nae" => new PBin(PBinOp.Lt, UCast(L(), _cmpSize), UCast(R(), _cmpSize), PType.Bool),
            "ae" or "nb" or "nc" => new PBin(PBinOp.Ge, UCast(L(), _cmpSize), UCast(R(), _cmpSize), PType.Bool),
            "be" or "na" => new PBin(PBinOp.Le, UCast(L(), _cmpSize), UCast(R(), _cmpSize), PType.Bool),
            "a" or "nbe" => new PBin(PBinOp.Gt, UCast(L(), _cmpSize), UCast(R(), _cmpSize), PType.Bool),
            "l" or "nge" => new PBin(PBinOp.Lt, L(), R(), PType.Bool),
            "ge" or "nl" => new PBin(PBinOp.Ge, L(), R(), PType.Bool),
            "le" or "ng" => new PBin(PBinOp.Le, L(), R(), PType.Bool),
            "g" or "nle" => new PBin(PBinOp.Gt, L(), R(), PType.Bool),
            "s" => new PBin(PBinOp.Ne, new PBin(PBinOp.And, L(), new PConst((ulong)signBitMask)), new PConst(0), PType.Bool),
            "ns" => new PBin(PBinOp.Eq, new PBin(PBinOp.And, L(), new PConst((ulong)signBitMask)), new PConst(0), PType.Bool),
            _ => new PName($"flag_{cc}", PType.Bool)
        };
    }

    private void InvalidateFlags() { _cmpValid = false; }

    // ------------------------------------------------------------------ main lift

    private void LiftOne(Instruction ins, List<PStmt> s, BasicBlock b)
    {
        var mn = ins.Mnemonic;
        if (mn.StartsWith("lock ")) mn = mn[5..];
        if (mn.StartsWith("rep ")) mn = mn[4..];
        if (mn.StartsWith("repne ")) mn = mn[6..];

        var parts = ins.Operands.Length > 0 ? SplitOps(ins.Operands) : Array.Empty<string>();
        string a0 = parts.Length > 0 ? parts[0] : "";
        string a1 = parts.Length > 1 ? parts[1] : "";

        switch (mn)
        {
            case "nop" or "endbr64" or "endbr32":
                break;

            case "mov":
            {
                var dst = ParseOp(a0);
                var src = ParseOp(a1);
                if (dst.Kind == "reg")
                {
                    var val = src.Kind == "imm" ? new PConst(src.Imm, PType.IntOf(Math.Max(dst.RegSize, 1), false))
                            : src.Kind == "reg" ? RegExpr(src.Reg, Math.Max(src.RegSize, 1))
                            : LoadExpr(src);
                    SetReg(dst.Reg, val, Math.Max(dst.RegSize, 1), s);
                }
                else if (dst.Kind == "mem")
                {
                    var val = src.Kind == "imm" ? new PConst(src.Imm, PType.IntOf(Math.Max(dst.MemSize, 1), false))
                            : RegExpr(src.Reg, Math.Max(src.RegSize, 1));
                    s.Add(new PAssign(LoadExpr(dst), val));
                    InvalidateFlags();
                }
                break;
            }

            case "movzx":
            {
                var dst = ParseOp(a0);
                var src = ParseOp(a1);
                PExpr val;
                if (src.Kind == "imm") val = new PConst(src.Imm & 0xFF, PType.U32);
                else if (src.Kind == "reg") val = Trunc(RegExpr(src.Reg, src.RegSize), src.RegSize);
                else val = Trunc(LoadExpr(src), src.MemSize);
                SetReg(dst.Reg, val, Math.Max(dst.RegSize, 1), s);
                break;
            }

            case "movsx" or "movsxd":
            {
                var dst = ParseOp(a0);
                var src = ParseOp(a1);
                PExpr raw = src.Kind == "imm" ? new PConst(src.Imm) : src.Kind == "reg" ? RegExpr(src.Reg, src.RegSize) : LoadExpr(src);
                int srcSize = src.Kind == "mem" ? src.MemSize : src.RegSize;
                var val = new PCast { Type = PType.IntOf(Math.Max(srcSize, 1), true), Operand = raw };
                SetReg(dst.Reg, new PCast { Type = PType.IntOf(Math.Max(dst.RegSize, 1), true), Operand = val }, Math.Max(dst.RegSize, 1), s);
                break;
            }

            case "lea":
            {
                var dst = ParseOp(a0);
                var src = ParseOp(a1);
                SetReg(dst.Reg, AddrExpr(src), Math.Max(dst.RegSize, 1), s);
                break;
            }

            case "add" or "sub" or "and" or "or" or "xor":
            {
                string op = mn switch { "add" => "+", "sub" => "-", "and" => "&", "or" => "|", _ => "^" };
                var dst = ParseOp(a0);
                var rhs = OpExpr(a1, dst.Kind == "reg" ? dst.RegSize : dst.MemSize);
                if (dst.Kind == "reg")
                {
                    SetReg(dst.Reg, rhs, dst.RegSize, s, op);
                    _cmpLeft = _regs.TryGetValue(dst.Reg, out var cur) ? cur : null;
                    _cmpRight = new PConst(0);
                    _cmpSize = dst.RegSize;
                    _cmpWasTest = mn is "and" or "or" or "xor";
                    _cmpValid = true;
                }
                else
                {
                    var mem = LoadExpr(dst);
                    s.Add(new PAssign(mem, rhs, op));
                    InvalidateFlags();
                }
                break;
            }

            case "cmp":
            {
                var l = ParseOp(a0);
                _cmpLeft = l.Kind == "imm" ? new PConst(l.Imm) : l.Kind == "reg" ? RegExpr(l.Reg, l.RegSize) : LoadExpr(l);
                var r = ParseOp(a1);
                _cmpRight = r.Kind == "imm" ? new PConst(r.Imm) : r.Kind == "reg" ? RegExpr(r.Reg, r.RegSize) : LoadExpr(r);
                _cmpSize = l.Kind == "reg" ? l.RegSize : l.Kind == "mem" ? l.MemSize : 8;
                _cmpWasTest = false;
                _cmpValid = true;
                break;
            }

            case "test":
            {
                var l = ParseOp(a0);
                _cmpLeft = l.Kind == "imm" ? new PConst(l.Imm) : l.Kind == "reg" ? RegExpr(l.Reg, l.RegSize) : LoadExpr(l);
                var r = ParseOp(a1);
                _cmpRight = r.Kind == "imm" ? new PConst(r.Imm) : r.Kind == "reg" ? RegExpr(r.Reg, r.RegSize) : LoadExpr(r);
                _cmpSize = l.Kind == "reg" ? l.RegSize : l.Kind == "mem" ? l.MemSize : 8;
                _cmpWasTest = true;
                _cmpValid = true;
                break;
            }

            case "inc" or "dec":
            {
                var dst = ParseOp(a0);
                if (dst.Kind == "reg")
                {
                    SetReg(dst.Reg, new PConst(1), dst.RegSize, s, mn == "inc" ? "+" : "-");
                }
                else
                {
                    s.Add(new PAssign(LoadExpr(dst), new PConst(1), mn == "inc" ? "+" : "-"));
                }
                break;
            }

            case "shl" or "sal" or "shr" or "sar":
            {
                var dst = ParseOp(a0);
                // one-operand form ("shl eax") shifts by 1 implicitly
                var cnt = parts.Length >= 2 ? ParseOp(a1) : new Op { Kind = "imm", Imm = 1 };
                string op = mn is "shl" or "sal" ? "<<" : ">>";
                PExpr rhs = cnt.Kind == "imm" ? new PConst(cnt.Imm) : cnt.Kind == "reg" ? RegExpr(cnt.Reg, cnt.RegSize) : new PConst(cnt.Imm);
                if (dst.Kind == "reg")
                {
                    if (mn == "sar")
                    {
                        // sign-extend semantics: cast to signed then shift
                        var signed = new PCast { Type = PType.IntOf(dst.RegSize, true), Operand = RegExpr(dst.Reg, dst.RegSize) };
                        var shifted = new PBin(PBinOp.Sar, signed, rhs);
                        SetReg(dst.Reg, shifted, dst.RegSize, s);
                    }
                    else SetReg(dst.Reg, rhs, dst.RegSize, s, op);
                }
                else s.Add(new PAssign(LoadExpr(dst), rhs, op));
                InvalidateFlags();
                break;
            }

            case "imul":
            {
                var dst = ParseOp(a0);
                if (parts.Length >= 3)
                {
                    var m1 = OpExpr(a1, dst.RegSize);
                    var m2 = OpExpr(parts[2], dst.RegSize);
                    SetReg(dst.Reg, new PBin(PBinOp.Mul, m1, m2), dst.RegSize, s);
                }
                else if (parts.Length >= 2 && dst.Kind == "reg")
                {
                    SetReg(dst.Reg, OpExpr(a1, dst.RegSize), dst.RegSize, s, "*");
                }
                else
                {
                    // one-operand form: rdx:rax = rax * src
                    var src = OpExpr(a0, 8);
                    SetReg("rax", new PBin(PBinOp.Mul, new PReg("rax", PType.U64), src), 8, s);
                }
                InvalidateFlags();
                break;
            }

            case "mul" or "div" or "idiv":
            {
                var src = OpExpr(a0, 8);
                bool signed = mn != "div";
                var op = mn == "mul" ? PBinOp.Mul : PBinOp.Div;
                var cast = new PCast { Type = signed ? PType.I64 : PType.U64, Operand = new PReg("rax", PType.U64) };
                if (mn == "mul")
                {
                    SetReg("rax", new PBin(PBinOp.Mul, cast, src), 8, s);
                }
                else
                {
                    SetReg("rax", new PBin(PBinOp.Div, new PReg("rax", signed ? PType.I64 : PType.U64), src), 8, s);
                    SetReg("rdx", new PBin(PBinOp.Mod, new PReg("rax", signed ? PType.I64 : PType.U64), src), 8, s);
                }
                InvalidateFlags();
                break;
            }

            case "neg":
            {
                var dst = ParseOp(a0);
                var cur = dst.Kind == "reg" ? RegExpr(dst.Reg, dst.RegSize) : LoadExpr(dst);
                var v = new PUn("-", cur);
                if (dst.Kind == "reg") SetReg(dst.Reg, v, dst.RegSize, s);
                else s.Add(new PAssign(cur, v));
                InvalidateFlags();
                break;
            }

            case "not":
            {
                var dst = ParseOp(a0);
                var cur = dst.Kind == "reg" ? RegExpr(dst.Reg, dst.RegSize) : LoadExpr(dst);
                var v = new PUn("~", cur);
                if (dst.Kind == "reg") SetReg(dst.Reg, v, dst.RegSize, s);
                else s.Add(new PAssign(cur, v));
                InvalidateFlags();
                break;
            }

            case "xchg":
            {
                var l = ParseOp(a0);
                var r = ParseOp(a1);
                var lv = l.Kind == "reg" ? RegExpr(l.Reg, l.RegSize) : LoadExpr(l);
                var rv = r.Kind == "reg" ? RegExpr(r.Reg, r.RegSize) : LoadExpr(r);
                if (l.Kind == "reg") SetReg(l.Reg, rv, l.RegSize, s); else s.Add(new PAssign(LoadExpr(l), rv));
                if (r.Kind == "reg") SetReg(r.Reg, lv, r.RegSize, s); else s.Add(new PAssign(LoadExpr(r), lv));
                break;
            }

            case "push":
            {
                var src = ParseOp(a0);
                PExpr v = src.Kind == "imm" ? new PConst(src.Imm) : src.Kind == "reg" ? RegExpr(src.Reg, src.RegSize) : LoadExpr(src);
                _rspDelta -= 8;
                s.Add(new PAssign(SlotVar(_rspDelta, 8), v));
                break;
            }

            case "pop":
            {
                var dst = ParseOp(a0);
                var v = SlotVar(_rspDelta, 8);
                _rspDelta += 8;
                if (dst.Kind == "reg") SetReg(dst.Reg, v, dst.RegSize, s);
                break;
            }

            case var _ when mn.StartsWith("set"):
            {
                var dst = ParseOp(a0);
                var cc = mn[3..];
                var cond = _cmpValid ? CondFromCc(cc) : new PName($"flag_{cc}", PType.Bool);
                var v = new PTernary { Cond = cond, True = new PConst(1, PType.U8), False = new PConst(0, PType.U8) };
                if (dst.Kind == "reg") SetReg(dst.Reg, v, 1, s);
                else s.Add(new PAssign(LoadExpr(dst), v));
                break;
            }

            case var _ when mn.StartsWith("cmov"):
            {
                var dst = ParseOp(a0);
                var src = parts.Length >= 2 ? OpExpr(a1, dst.RegSize) : new PConst(0);
                var cc = mn[4..];
                var cond = _cmpValid ? CondFromCc(cc) : new PName($"flag_{cc}", PType.Bool);
                var cur = RegExpr(dst.Reg, dst.RegSize);
                SetReg(dst.Reg, new PTernary { Cond = cond, True = src, False = cur }, dst.RegSize, s);
                break;
            }

            case var _ when (mn.StartsWith("j") && mn != "jmp") || mn is "loop" or "loope" or "loopne":
            {
                // conditional branch: translate flags into the block condition (true => target)
                var cc = mn.StartsWith("j") && mn.Length > 1 ? mn[1..] : "flag";
                b.IsCond = true;
                b.Cond = _cmpValid && cc.Length <= 2 ? CondFromCc(cc) : new PName($"flag_{cc}", PType.Bool);
                break;
            }

            case "call":
            {
                EmitCall(ins, s, isJump: false);
                break;
            }

            case "jmp":
            {
                // tail call if target outside function
                if (ins.Group != InsGroup.Jump || ins.Target == 0)
                {
                    EmitCall(ins, s, isJump: true);
                    s.Add(new PReturn(null));
                    b.IsRet = true;
                }
                break;
            }

            case "ret" or "retn":
                break; // handled at block level

            case "leave":
                s.Add(new PComment("leave"));
                break;

            case "cdq" or "cdqe" or "cqo" or "cwde":
                s.Add(new PComment(mn));
                break;

            case "int3":
                s.Add(new PExprStmt(new PCall { CalleeName = "int3", Annotation = "trap" }));
                break;

            default:
                s.Add(new PExprStmt(new PCall { CalleeName = "__asm__", Args = { new PConst($"{ins.Text}") }, Annotation = null }));
                InvalidateFlags();
                break;
        }
    }

    private void EmitCall(Instruction ins, List<PStmt> s, bool isJump)
    {
        // collect args: convention regs that were defined since last call, in order, stop at gap
        var args = new List<PExpr>();
        foreach (var r in ArgRegs)
        {
            if (_defined.Contains(r) && _regs.TryGetValue(r, out var e)) args.Add(e);
            else break;
        }

        PCall call;
        if (!isJump && ins.Group == InsGroup.Call && ins.Target != 0)
        {
            call = new PCall
            {
                CalleeName = _names.TryGetValue(ins.Target, out var nm) ? nm : $"sub_{ins.Target:X}",
                CalleeAddress = ins.Target
            };
        }
        else
        {
            if (ins.Operands.Length > 0)
            {
                var op = ParseOp(ins.Operands);
                PExpr t = op.Kind == "reg" ? RegExpr(op.Reg, op.RegSize) : op.Kind == "mem" ? LoadExpr(op) : new PConst(op.Imm);
                call = new PCall { Indirect = true, Target = t, CalleeName = t is PName pn ? pn.Name : "" };
            }
            else
            {
                call = new PCall { Indirect = true, Target = new PConst(0), CalleeName = "sub_unknown" };
            }
        }
        call.Args = args;
        s.Add(new PExprStmt(call));
        // return value
        _regs["rax"] = new PCall
        {
            CalleeName = call.Indirect ? (call.Target is PName pn2 ? pn2.Name : "func") : call.CalleeName,
            CalleeAddress = call.CalleeAddress,
            Indirect = call.Indirect,
            Target = call.Target,
            ReturnType = PType.U64
        };
        // caller-saved registers clobbered
        _regs.Remove("rcx"); _regs.Remove("rdx"); _regs.Remove("rsi"); _regs.Remove("rdi");
        _regs.Remove("r8"); _regs.Remove("r9"); _regs.Remove("r10"); _regs.Remove("r11");
        InvalidateFlags();
    }

    private static string[] SplitOps(string ops)
    {
        var list = new List<string>();
        int depth = 0; var cur = new System.Text.StringBuilder();
        foreach (var c in ops)
        {
            if (c == '[') depth++;
            if (c == ']') depth--;
            if (c == ',' && depth == 0) { list.Add(cur.ToString().Trim()); cur.Clear(); }
            else cur.Append(c);
        }
        if (cur.Length > 0) list.Add(cur.ToString().Trim());
        return list.ToArray();
    }

    /// <summary>After lifting: finalize parameter list based on registers actually consumed.</summary>
    public List<PParam> BuildParams()
    {
        var list = new List<PParam>();
        int i = 0;
        foreach (var r in ArgRegs)
        {
            if (_usedRegs.Contains(r))
                list.Add(new PParam($"arg{i}", PType.IntOf(8, false)));
            i++;
        }
        if (list.Count == 0 && _usedRegs.Count > 0)
        {
            // fallback: first used arg reg
            foreach (var r in ArgRegs)
            {
                if (_usedRegs.Contains(r)) { list.Add(new PParam("arg0", PType.U64)); break; }
            }
        }
        return list;
    }

    public readonly HashSet<string> _usedRegs = new();
}
