using RosettaForge.Core.Binary;
using RosettaForge.Core.Disasm;
using RosettaForge.Core.Ir;
using RosettaForge.Core.Meta;

namespace RosettaForge.Core.Analysis;

/// <summary>
/// Lifts CIL (managed IL) method bodies into IR. Uses the shared CFG + Structurer
/// by mapping IL offsets onto pseudo-instructions. Stack states are propagated
/// across single-pred edges; joins reset to empty (pops of an empty stack yield
/// a placeholder so the decompiler never crashes).
/// </summary>
public sealed class IlLifter
{
    private readonly CliImage _img;
    private readonly CliMethod _method;
    private readonly Dictionary<int, List<PExpr>> _startStacks = new();
    private readonly Dictionary<int, List<PStmt>> _blockStmts = new();
    private int _stkCounter;

    public IlLifter(CliImage img, CliMethod method)
    {
        _img = img;
        _method = method;
    }

    public IReadOnlyDictionary<int, List<PStmt>> BlockStmts => _blockStmts;

    /// <summary>Map IL opcodes onto pseudo-instructions for the shared CFG builder.</summary>
    public static List<Instruction> DecodeIl(byte[] code, CliImage img)
    {
        var list = new List<Instruction>();
        int pos = 0;
        while (pos < code.Length)
        {
            int off = pos;
            int op = code[pos++];
            string mn;
            InsGroup g = InsGroup.Normal;
            ulong target = 0;
            string operands = "";
            long imm = 0;

            if (op == 0xFE)
            {
                if (pos >= code.Length) break;
                int op2 = code[pos++];
                mn = op2 switch { 0x00 => "arglist", 0x01 => "ceq", 0x02 => "cgt", 0x03 => "cgt.un", 0x04 => "clt", 0x05 => "clt.un", 0x06 => "ldftn", 0x09 => "ldarg", 0x0A => "ldarga", 0x0B => "starg", 0x0C => "ldloc", 0x0D => "ldloca", 0x0E => "stloc", 0x0F => "localloc", 0x11 => "endfilter", 0x12 => "unaligned.", 0x13 => "volatile.", 0x14 => "tail.", 0x15 => "initobj", 0x16 => "constrained.", 0x17 => "cpblk", 0x18 => "initblk", 0x1A => "rethrow", 0x1C => "sizeof", 0x1D => "refanytype", _ => "fe_" + op2.ToString("X2") };
                if (mn is "ldarg" or "starg" or "ldloc" or "stloc" or "ldarga" or "ldloca" && pos + 2 <= code.Length)
                {
                    operands = (code[pos] | (code[pos + 1] << 8)).ToString();
                    pos += 2;
                }
                else if (mn is "ldftn" or "ldvirtftn" && pos + 4 <= code.Length)
                {
                    uint tok = (uint)(code[pos] | (code[pos + 1] << 8) | (code[pos + 2] << 16) | (code[pos + 3] << 24));
                    operands = "0x" + tok.ToString("X");
                    pos += 4;
                }
            }
            else
            {
                switch (op)
                {
                    case 0x00: mn = "nop"; break;
                    case 0x02: mn = "ldarg"; operands = "0"; break;
                    case 0x03: mn = "ldarg"; operands = "1"; break;
                    case 0x04: mn = "ldarg"; operands = "2"; break;
                    case 0x05: mn = "ldarg"; operands = "3"; break;
                    case 0x06: mn = "ldloc"; operands = "0"; break;
                    case 0x07: mn = "ldloc"; operands = "1"; break;
                    case 0x08: mn = "ldloc"; operands = "2"; break;
                    case 0x09: mn = "ldloc"; operands = "3"; break;
                    case 0x0A: mn = "stloc"; operands = "0"; break;
                    case 0x0B: mn = "stloc"; operands = "1"; break;
                    case 0x0C: mn = "stloc"; operands = "2"; break;
                    case 0x0D: mn = "stloc"; operands = "3"; break;
                    case 0x0E: mn = "ldarg"; operands = code[pos++].ToString(); break;
                    case 0x0F: mn = "ldarga"; operands = code[pos++].ToString(); break;
                    case 0x10: mn = "starg"; operands = code[pos++].ToString(); break;
                    case 0x11: mn = "ldloc"; operands = code[pos++].ToString(); break;
                    case 0x12: mn = "ldloca"; operands = code[pos++].ToString(); break;
                    case 0x13: mn = "stloc"; operands = code[pos++].ToString(); break;
                    case 0x14: mn = "ldnull"; break;
                    case 0x15: mn = "ldc.i4"; operands = "-1"; break;
                    case >= 0x16 and <= 0x1E: mn = "ldc.i4"; operands = (op - 0x16).ToString(); break;
                    case 0x1F: mn = "ldc.i4"; operands = ((sbyte)code[pos]).ToString(); pos++; break;
                    case 0x20:
                        mn = "ldc.i4";
                        imm = code[pos] | (code[pos + 1] << 8) | (code[pos + 2] << 16) | (code[pos + 3] << 24);
                        operands = "0x" + ((uint)imm).ToString("X"); pos += 4; break;
                    case 0x21:
                        mn = "ldc.i8";
                        ulong v8 = 0; for (int i = 7; i >= 0; i--) v8 = (v8 << 8) | code[pos + i];
                        operands = "0x" + v8.ToString("X"); pos += 8; break;
                    case 0x22: mn = "ldc.r4"; pos += 4; mn = "nop"; break;
                    case 0x23: mn = "ldc.r8"; pos += 8; mn = "nop"; break;
                    case 0x25: mn = "dup"; break;
                    case 0x26: mn = "pop"; break;
                    case 0x27: mn = "jmp"; g = InsGroup.Call; break;
                    case 0x28: case 0x6F: case 0x73:
                        mn = op == 0x73 ? "newobj" : "call";
                        g = InsGroup.Call;
                        break;
                    case 0x2A: mn = "ret"; g = InsGroup.Ret; break;
                    case 0x2B: mn = "br"; g = InsGroup.Jump; break;
                    case 0x2C: mn = "brfalse"; g = InsGroup.CondJump; break;
                    case 0x2D: mn = "brtrue"; g = InsGroup.CondJump; break;
                    case >= 0x2E and <= 0x37:
                        mn = (op - 0x2E) switch { 0 => "beq", 1 => "bge", 2 => "bgt", 3 => "ble", 4 => "blt", 5 => "bne.un", 6 => "bge.un", 7 => "bgt.un", 8 => "ble.un", 9 => "blt.un", _ => "br" };
                        g = InsGroup.CondJump;
                        break;
                    case 0x38: mn = "br"; g = InsGroup.Jump; break;
                    case 0x39: mn = "brfalse"; g = InsGroup.CondJump; break;
                    case 0x3A: mn = "brtrue"; g = InsGroup.CondJump; break;
                    case >= 0x3B and <= 0x44:
                        mn = (op - 0x3B) switch { 0 => "beq", 1 => "bge", 2 => "bgt", 3 => "ble", 4 => "blt", 5 => "bne.un", 6 => "bge.un", 7 => "bgt.un", 8 => "ble.un", 9 => "blt.un", _ => "br" };
                        g = InsGroup.CondJump;
                        break;
                    case 0x45: mn = "switch"; g = InsGroup.Jump; break;
                    case >= 0x58 and <= 0x66:
                        mn = (op - 0x58) switch
                        {
                            0 => "add", 1 => "sub", 2 => "mul", 3 => "div", 4 => "div.un", 5 => "rem", 6 => "rem.un",
                            7 => "and", 8 => "or", 9 => "xor", 10 => "shl", 11 => "shr", 12 => "shr.un", 13 => "not", 14 => "neg",
                            _ => "op"
                        };
                        break;
                    case >= 0x67 and <= 0x70: mn = "conv"; break;
                    case 0x72: mn = "ldstr"; break;
                    case 0x74: mn = "castclass"; break;
                    case 0x75: mn = "isinst"; break;
                    case 0x79: mn = "unbox"; break;
                    case 0x7A: mn = "throw"; g = InsGroup.Ret; break;
                    case 0x7B: mn = "ldfld"; break;
                    case 0x7C: mn = "ldflda"; break;
                    case 0x7D: mn = "stfld"; break;
                    case 0x7E: mn = "ldsfld"; break;
                    case 0x7F: mn = "ldsflda"; break;
                    case 0x80: mn = "stsfld"; break;
                    case 0x81: mn = "stobj"; break;
                    case 0x8C: mn = "box"; break;
                    case 0x8D: mn = "newarr"; break;
                    case 0x8E: mn = "ldlen"; break;
                    case >= 0x8F and <= 0x98: mn = "ldelem"; break;
                    case >= 0x99 and <= 0xA2: mn = "stelem"; break;
                    case 0xA3: mn = "ldelem"; break;
                    case 0xA4: mn = "stelem"; break;
                    case 0xA5: mn = "ldelem"; break;
                    case >= 0xD0 and <= 0xD6: mn = "conv"; break;
                    default:
                        mn = "il_" + op.ToString("X2");
                        break;
                }

                // branch immediates
                if (op is 0x2B or 0x2C or 0x2D or >= 0x2E and <= 0x37)
                {
                    sbyte rel = (sbyte)code[pos];
                    target = (ulong)(off + 2 + rel);
                    operands = "0x" + target.ToString("X");
                    pos += 1;
                }
                else if (op is 0x38 or 0x39 or 0x3A or >= 0x3B and <= 0x44)
                {
                    int rel = code[pos] | (code[pos + 1] << 8) | (code[pos + 2] << 16) | (code[pos + 3] << 24);
                    target = (ulong)(off + 5 + rel);
                    operands = "0x" + target.ToString("X");
                    pos += 4;
                }
                else if (op is 0x27 or 0x28 or 0x6F or 0x73 or 0x72 or 0x74 or 0x75 or 0x79 or 0x7B or 0x7C or 0x7D or 0x7E or 0x7F or 0x80 or 0x8C or 0x8D or 0x8F or 0xA3 or 0xA4 or 0xA5)
                {
                    if (pos + 4 <= code.Length)
                    {
                        uint tok = (uint)(code[pos] | (code[pos + 1] << 8) | (code[pos + 2] << 16) | (code[pos + 3] << 24));
                        operands = "0x" + tok.ToString("X");
                    }
                    pos += 4;
                }
            }

            var bytes = new byte[pos - off];
            Array.Copy(code, off, bytes, 0, Math.Min(bytes.Length, code.Length - off));
            list.Add(new Instruction
            {
                Address = (ulong)off,
                Size = pos - off,
                Mnemonic = mn,
                Operands = operands,
                Group = g,
                Target = target,
                Immediate = imm,
                Bytes = bytes
            });
        }
        return list;
    }

    public static byte[] ReadIlBody(BinaryFile bin, ulong bodyOff, out List<PVarDecl>? locals, CliImage img)
    {
        locals = null;
        var head = bin.ReadBytes((long)bodyOff, 1);
        if (head.Length == 0) return Array.Empty<byte>();
        byte h0 = head[0];
        if ((h0 & 3) == 2)
        {
            return bin.ReadBytes((long)bodyOff + 1, h0 >> 2);
        }
        var hb = bin.ReadBytes((long)bodyOff, 12);
        if (hb.Length < 12) return Array.Empty<byte>();
        int codeSize = hb[4] | (hb[5] << 8) | (hb[6] << 16) | (hb[7] << 24);
        uint sigTok = (uint)(hb[8] | (hb[9] << 8) | (hb[10] << 16) | (hb[11] << 24));
        locals = img.ParseLocalsFor((long)bodyOff);
        return bin.ReadBytes((long)bodyOff + 12, codeSize);
    }

    // ------------------------------------------------------------------ lifting

    public void Lift(ControlFlowGraph cfg, byte[] il)
    {
        var ilMap = new Dictionary<ulong, Instruction>();
        foreach (var i in cfg.Blocks.SelectMany(b => b.Instructions)) ilMap[i.Address] = i;

        foreach (var b in cfg.Blocks)
        {
            var stack = _startStacks.TryGetValue(b.Id, out var st) ? new List<PExpr>(st) : new List<PExpr>();
            var stmts = new List<PStmt>();

            foreach (var ins in b.Instructions)
                LiftIl(ins, il, stack, stmts, b);

            if (b.IsRet)
            {
                PExpr? rv = null;
                if (_method.ReturnType.Kind != PTypeKind.Void && stack.Count > 0)
                {
                    rv = stack[^1];
                    stack.RemoveAt(stack.Count - 1);
                }
                b.RetValue = rv;
            }

            // propagate end stack to successors (single-pred only gets exact copy)
            foreach (var succ in b.Succs)
            {
                if (!_startStacks.ContainsKey(succ.Id))
                    _startStacks[succ.Id] = new List<PExpr>(stack);
            }

            _blockStmts[b.Id] = stmts;
        }
    }

    private PExpr Pop(List<PExpr> stack)
    {
        if (stack.Count > 0)
        {
            var v = stack[^1];
            stack.RemoveAt(stack.Count - 1);
            return v;
        }
        return new PName($"$stk{_stkCounter++}");
    }

    private void Push(List<PExpr> stack, PExpr e) => stack.Add(e);

    private string ParamName(int idx)
    {
        // slot 0 = this for instance methods; prefer real metadata names
        int p = _method.IsStatic ? idx : idx - 1;
        if (p < 0) return "this";
        var ps = _method.Params;
        if (p < ps.Count && !string.IsNullOrWhiteSpace(ps[p].Name)) return ps[p].Name;
        return $"arg{p}";
    }

    private string LocName(int idx)
    {
        var l = _method.Locals;
        if (l != null && idx < l.Count) return l[idx].Name;
        return $"loc_{idx}";
    }

    private void LiftIl(Instruction ins, byte[] il, List<PExpr> stack, List<PStmt> s, BasicBlock b)
    {
        var mn = ins.Mnemonic;

        switch (mn)
        {
            case "nop" or "il_XX":
                break;

            case "ldarg":
            {
                int idx = int.Parse(ins.Operands);
                var p = idx < _method.Params.Count ? _method.Params[idx] : null;
                Push(stack, new PName(p?.Name ?? ParamName(idx), p?.Type ?? PType.Unknown));
                break;
            }

            case "ldarga":
            {
                int idx = int.Parse(ins.Operands);
                var p = idx < _method.Params.Count ? _method.Params[idx] : null;
                Push(stack, new PAddrOf(new PName(p?.Name ?? ParamName(idx))));
                break;
            }

            case "starg":
                s.Add(new PAssign(new PName(ParamName(int.Parse(ins.Operands))), Pop(stack)));
                break;

            case "ldloc":
                Push(stack, new PReg(LocName(int.Parse(ins.Operands)), PType.Unknown) { IsStackVar = true });
                break;

            case "ldloca":
                Push(stack, new PAddrOf(new PReg(LocName(int.Parse(ins.Operands))) { IsStackVar = true }));
                break;

            case "stloc":
                s.Add(new PAssign(new PReg(LocName(int.Parse(ins.Operands))) { IsStackVar = true }, Pop(stack)));
                break;

            case "ldnull":
                Push(stack, new PName("null", PType.Unknown));
                break;

            case "ldc.i4":
            {
                long v = ins.Operands.StartsWith("0x")
                    ? (long)Convert.ToUInt64(ins.Operands[2..], 16)
                    : long.Parse(ins.Operands);
                Push(stack, new PConst(unchecked((ulong)v), PType.I32));
                break;
            }
            case "ldc.i8":
            {
                ulong v = Convert.ToUInt64(ins.Operands[2..], 16);
                Push(stack, new PConst(v, PType.I64));
                break;
            }

            case "dup":
                if (stack.Count > 0) Push(stack, stack[^1]);
                break;

            case "pop":
                Pop(stack); // discard (v1.0 fix: pop of a call expression drops it)
                break;

            case "ldstr":
            {
                uint tok = Convert.ToUInt32(ins.Operands[2..], 16);
                var str = _img.GetUserString(tok) ?? "";
                Push(stack, new PConst(str));
                break;
            }

            case "call" or "callvirt" or "newobj":
            {
                uint tok = Convert.ToUInt32(ins.Operands[2..], 16);
                var name = mn == "newobj" ? "new " + (_img.NameOfToken(tok) ?? "object") : (_img.NameOfToken(tok) ?? $"method_{tok & 0xFFFFFF:X}");
                int argc = 0; bool hasRet = true;
                var sig = _img.SigOfToken(tok);
                if (sig != null) { argc = sig.Value.Argc; hasRet = sig.Value.HasRet; }
                else if (mn == "newobj") { argc = 0; hasRet = true; }

                var args = new List<PExpr>();
                for (int i = argc - 1; i >= 0; i--)
                {
                    var a = Pop(stack);
                    if (i < args.Capacity) { }
                    args.Insert(0, a);
                }
                var call = new PCall { CalleeName = name, Args = args, ReturnType = hasRet ? PType.Unknown : PType.Void };
                if (hasRet) Push(stack, call);
                else s.Add(new PExprStmt(call));
                break;
            }

            case "ret":
                break; // handled at block end

            case "br":
                break;

            case "brtrue":
            {
                var v = Pop(stack);
                b.IsCond = true;
                b.Cond = v;
                break;
            }

            case "brfalse":
            {
                var v = Pop(stack);
                b.IsCond = true;
                b.Cond = new PUn("!", v);
                break;
            }

            case "beq" or "bne.un" or "bge" or "bge.un" or "bgt" or "bgt.un" or "ble" or "ble.un" or "blt" or "blt.un":
            {
                var r = Pop(stack);
                var l = Pop(stack);
                b.IsCond = true;
                bool unsigned = mn.EndsWith(".un");
                b.Cond = mn switch
                {
                    "beq" => new PBin(PBinOp.Eq, l, r, PType.Bool),
                    "bne.un" => new PBin(PBinOp.Ne, l, r, PType.Bool),
                    "bge" => new PBin(PBinOp.Ge, l, r, PType.Bool),
                    "bge.un" => new PBin(PBinOp.Ge, unsigned ? U(l) : l, unsigned ? U(r) : r, PType.Bool),
                    "bgt" => new PBin(PBinOp.Gt, l, r, PType.Bool),
                    "bgt.un" => new PBin(PBinOp.Gt, U(l), U(r), PType.Bool),
                    "ble" => new PBin(PBinOp.Le, l, r, PType.Bool),
                    "ble.un" => new PBin(PBinOp.Le, U(l), U(r), PType.Bool),
                    "blt" => new PBin(PBinOp.Lt, l, r, PType.Bool),
                    _ => new PBin(PBinOp.Lt, U(l), U(r), PType.Bool)
                };
                break;
            }

            case "add" or "sub" or "mul" or "div" or "div.un" or "rem" or "rem.un" or "and" or "or" or "xor" or "shl" or "shr" or "shr.un":
            {
                var r = Pop(stack);
                var l = Pop(stack);
                Push(stack, mn switch
                {
                    "add" => new PBin(PBinOp.Add, l, r),
                    "sub" => new PBin(PBinOp.Sub, l, r),
                    "mul" => new PBin(PBinOp.Mul, l, r),
                    "div" or "div.un" => new PBin(PBinOp.Div, l, r),
                    "rem" or "rem.un" => new PBin(PBinOp.Mod, l, r),
                    "and" => new PBin(PBinOp.And, l, r),
                    "or" => new PBin(PBinOp.Or, l, r),
                    "xor" => new PBin(PBinOp.Xor, l, r),
                    "shl" => new PBin(PBinOp.Shl, l, r),
                    _ => new PBin(PBinOp.Shr, l, r)
                });
                break;
            }

            case "not":
                Push(stack, new PUn("~", Pop(stack)));
                break;

            case "neg":
                Push(stack, new PUn("-", Pop(stack)));
                break;

            case "conv":
                Push(stack, new PCast { Operand = Pop(stack) });
                break;

            case "castclass" or "isinst" or "box" or "unbox":
                Pop(stack); // annotation only
                break;

            case "ldfld" or "ldflda":
            {
                uint tok = Convert.ToUInt32(ins.Operands[2..], 16);
                var obj = Pop(stack);
                var fname = _img.NameOfToken(tok) ?? $"field_{tok & 0xFFFFFF:X}";
                Push(stack, mn == "ldflda" ? new PAddrOf(new PMember(obj, fname, arrow: false)) : new PMember(obj, fname, arrow: false));
                break;
            }

            case "stfld":
            {
                uint tok = Convert.ToUInt32(ins.Operands[2..], 16);
                var val = Pop(stack);
                var obj = Pop(stack);
                var fname = _img.NameOfToken(tok) ?? $"field_{tok & 0xFFFFFF:X}";
                s.Add(new PAssign(new PMember(obj, fname, arrow: false), val));
                break;
            }

            case "ldsfld":
            {
                uint tok = Convert.ToUInt32(ins.Operands[2..], 16);
                Push(stack, new PName(_img.NameOfToken(tok) ?? $"static_{tok & 0xFFFFFF:X}"));
                break;
            }

            case "stsfld":
            {
                uint tok = Convert.ToUInt32(ins.Operands[2..], 16);
                s.Add(new PAssign(new PName(_img.NameOfToken(tok) ?? $"static_{tok & 0xFFFFFF:X}"), Pop(stack)));
                break;
            }

            case "ldlen":
            {
                var arr = Pop(stack);
                Push(stack, new PCall { CalleeName = "len", Args = { arr }, ReturnType = PType.U64 });
                break;
            }

            case "ldelem":
            {
                var idx = Pop(stack);
                var arr = Pop(stack);
                Push(stack, new PIndex(arr, idx, 4));
                break;
            }

            case "stelem":
            {
                var val = Pop(stack);
                var idx = Pop(stack);
                var arr = Pop(stack);
                s.Add(new PAssign(new PIndex(arr, idx, 4), val));
                break;
            }

            case "newarr":
            {
                var cnt = Pop(stack);
                Push(stack, new PCall { CalleeName = "new_array", Args = { cnt }, ReturnType = PType.Unknown });
                break;
            }

            case "throw":
            {
                var v = Pop(stack);
                s.Add(new PExprStmt(new PCall { CalleeName = "throw", Args = { v } }));
                break;
            }

            default:
                s.Add(new PComment(ins.Text));
                break;
        }
    }

    private static PExpr U(PExpr e) => new PCast { Type = PType.U64, Operand = e };
}
