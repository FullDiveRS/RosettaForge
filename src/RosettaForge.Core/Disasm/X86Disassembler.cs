using System.Text;

namespace RosettaForge.Core.Disasm;

/// <summary>
/// Self-contained x86 / x64 (Intel-syntax) disassembler covering the common integer
/// + baseline SSE instruction set. Unknown opcodes emit a single "db" byte.
/// </summary>
public sealed class X86Disassembler
{
    private readonly bool _64;
    private byte[] _code = Array.Empty<byte>();
    private int _pos, _end;
    private ulong _va;

    private bool _op66, _addr67, _rep, _repne, _lock;
    private int _seg = -1;
    private int _rex = -1;                       // -1 = absent
    private int RexBits => _rex < 0 ? 0 : _rex & 7;  // B/X/R only
    private bool RexW => _rex >= 0 && (_rex & 8) != 0;

    public X86Disassembler(bool is64) { _64 = is64; }

    public static List<Instruction> DecodeRange(bool is64, byte[] code, ulong baseVa, int maxCount = 200000)
    {
        var d = new X86Disassembler(is64);
        var list = new List<Instruction>(Math.Min(maxCount, 65536));
        int pos = 0;
        while (pos < code.Length && list.Count < maxCount)
        {
            var ins = d.DecodeAt(baseVa + (ulong)pos, code, pos);
            if (ins == null || ins.Size <= 0) break;
            list.Add(ins);
            pos += ins.Size;
        }
        return list;
    }

    public Instruction? DecodeAt(ulong va, byte[] code, int pos)
    {
        _code = code; _pos = pos; _va = va; _end = code.Length;
        _op66 = _addr67 = _rep = _repne = _lock = false;
        _seg = -1; _rex = -1;
        int start = pos;

        try
        {
            while (pos < _end)
            {
                int b = code[pos];
                if (b == 0x66) { _op66 = true; pos++; }
                else if (b == 0x67) { _addr67 = true; pos++; }
                else if (b == 0xF3) { _rep = true; pos++; }
                else if (b == 0xF2) { _repne = true; pos++; }
                else if (b == 0xF0) { _lock = true; pos++; }
                else if (b is 0x2E or 0x36 or 0x3E or 0x26 or 0x64 or 0x65) { _seg = b; pos++; }
                else if (_64 && b >= 0x40 && b <= 0x4F) { _rex = b; pos++; }
                else break;
            }
            _pos = pos;   // sync field with prefix-loop cursor (helpers read from _pos)
            if (pos >= _end) return MakeNop(va, start, (int)(pos - start));

            int op = code[pos++];
            _pos = pos;   // opcode consumed — helpers continue from here
            var ins = new Instruction { Address = va };

            switch (op)
            {
                case 0x90 when _rex < 0:
                    return Done(ins, start, "nop", "");
                case >= 0x50 and <= 0x57:
                    return Done(ins, start, "push", RegStack(op - 0x50));
                case >= 0x58 and <= 0x5F:
                    return Done(ins, start, "pop", RegStack(op - 0x58), InsGroup.Pop);
                case 0x68: return Done(ins, start, "push", Imm32S(), InsGroup.Push);
                case 0x6A: return Done(ins, start, "push", Imm8S(), InsGroup.Push);
                case 0x69:
                    {
                        var (m, rm2) = ModRM();
                        return Done(ins, start, "imul", $"{RegName(rm2, Wide())}, {m}, {Imm32S()}");
                    }
                case 0x6B:
                    {
                        var (m, rm2) = ModRM();
                        return Done(ins, start, "imul", $"{RegName(rm2, Wide())}, {m}, {Imm8S()}");
                    }
                case >= 0x70 and <= 0x7F:
                    {
                        long rel = Imm8SL();
                        ulong t = va + (ulong)(_pos - start) + (ulong)rel;
                        return Done(ins, start, "j" + CcName(op - 0x70), $"0x{t:X}", InsGroup.CondJump, t, rel);
                    }
                case >= 0x00 and <= 0x3D when (op & 7) <= 5 && (op & 7) != 6:
                {
                    // ALU group: add/or/adc/sbb/and/sub/xor/cmp
                    string name = Grp1Name((op >> 3) & 7);
                    bool byte8 = (op & 1) == 0;
                    bool toReg = (op & 2) != 0;
                    if ((op & 7) == 4) return Done(ins, start, name, $"al, {Imm8()}");
                    if ((op & 7) == 5) return Done(ins, start, name, $"{Acc(!byte8)}, {(byte8 ? Imm8() : Imm32S())}");
                    var (m, reg) = ModRM();
                    var r = RegName(reg, !byte8);
                    return Done(ins, start, name, toReg ? $"{r}, {m}" : $"{m}, {r}");
                }
                case 0x80: case 0x81: case 0x83:
                    {
                        var (m, reg) = ModRM();
                        string imm = op == 0x81 ? (_op66 ? Imm16() : Imm32S()) : Imm8S();
                        return Done(ins, start, Grp1Name(reg), $"{m}, {imm}");
                    }
                case 0x84: case 0x85:
                    {
                        var (m, reg) = ModRM();
                        return Done(ins, start, "test", $"{m}, {RegName(reg, op == 0x85)}");
                    }
                case 0x86: case 0x87:
                    {
                        var (m, reg) = ModRM();
                        return Done(ins, start, "xchg", $"{m}, {RegName(reg, op == 0x87)}");
                    }
                case 0x88: case 0x89: case 0x8A: case 0x8B:
                    {
                        bool regToMem = op < 0x8A;   // 88/89: MOV r/m, r ; 8A/8B: MOV r, r/m
                        bool wide = (op & 1) != 0;
                        var (m, reg) = ModRM();
                        return Done(ins, start, "mov", regToMem ? $"{m}, {RegName(reg, wide)}" : $"{RegName(reg, wide)}, {m}", InsGroup.Mov);
                    }
                case 0x8D:
                    {
                        var (m, reg) = ModRM();
                        return Done(ins, start, "lea", $"{RegName(reg, true)}, {m}", InsGroup.Lea);
                    }
                case 0x8F:
                    {
                        var (m, _) = ModRM();
                        return Done(ins, start, "pop", m, InsGroup.Pop);
                    }
                case 0x98: return Done(ins, start, "cwde", "");
                case 0x99: return Done(ins, start, "cdq", "");
                case 0x9C: return Done(ins, start, "pushf", "");
                case 0x9D: return Done(ins, start, "popf", "");
                case 0xA8: return Done(ins, start, "test", $"al, {Imm8()}");
                case 0xA9: return Done(ins, start, "test", $"{Acc(Wide())}, {Imm32S()}");
                case >= 0xB0 and <= 0xB7:
                    return Done(ins, start, "mov", $"{Reg8(op - 0xB0)}, {Imm8()}", InsGroup.Mov);
                case >= 0xB8 and <= 0xBF:
                    {
                        string imm;
                        if (_64 && RexW) imm = Imm64();
                        else if (_op66) imm = Imm16();
                        else imm = Imm32S();
                        return Done(ins, start, "mov", $"{Reg64(op - 0xB8)}, {imm}", InsGroup.Mov);
                    }
                case 0xC0: case 0xC1:
                    {
                        var (m, reg) = ModRM();
                        return Done(ins, start, ShiftName(reg), $"{m}, {Imm8()}");
                    }
                case 0xC2: { long i = Imm16L(); return Done(ins, start, "ret", $"{i}", InsGroup.Ret); }
                case 0xC3: return Done(ins, start, "ret", "", InsGroup.Ret);
                case 0xC6: case 0xC7:
                    {
                        var (m, reg) = ModRM();
                        if (reg != 0) return Db(ins, start);
                        string imm = op == 0xC7 ? (_op66 ? Imm16() : Imm32S()) : Imm8();
                        return Done(ins, start, "mov", $"{m}, {imm}", InsGroup.Mov);
                    }
                case 0xC9: return Done(ins, start, "leave", "");
                case 0xCC: return Done(ins, start, "int3", "", InsGroup.Int);
                case 0xCD: { Imm8(); return Done(ins, start, "int", "", InsGroup.Int); }
                case 0xD0: case 0xD1: case 0xD2: case 0xD3:
                    {
                        var (m, reg) = ModRM();
                        string by = op is 0xD0 or 0xD1 ? "1" : "cl";
                        return Done(ins, start, ShiftName(reg), $"{m}, {by}");
                    }
                case 0xE8:
                    {
                        long rel = Imm32L();
                        ulong t = va + (ulong)(_pos - start) + (ulong)rel;
                        return Done(ins, start, "call", $"0x{t:X}", InsGroup.Call, t, rel);
                    }
                case 0xE9:
                    {
                        long rel = Imm32L();
                        ulong t = va + (ulong)(_pos - start) + (ulong)rel;
                        return Done(ins, start, "jmp", $"0x{t:X}", InsGroup.Jump, t, rel);
                    }
                case 0xEB:
                    {
                        long rel = Imm8SL();
                        ulong t = va + (ulong)(_pos - start) + (ulong)rel;
                        return Done(ins, start, "jmp", $"0x{t:X}", InsGroup.Jump, t, rel);
                    }
                case 0xE0: case 0xE1: case 0xE2:
                    {
                        long rel = Imm8SL();
                        ulong t = va + (ulong)(_pos - start) + (ulong)rel;
                        return Done(ins, start, op == 0xE2 ? "loop" : op == 0xE0 ? "loopne" : "loope", $"0x{t:X}", InsGroup.CondJump, t, rel);
                    }
                case 0xF6: case 0xF7:
                    {
                        var (m, reg) = ModRM();
                        string name = reg switch { 0 or 1 => "test", 2 => "not", 3 => "neg", 4 => "mul", 5 => "imul", 6 => "div", 7 => "idiv", _ => "?" };
                        string imm = "";
                        if (reg is 0 or 1) imm = ", " + (op == 0xF7 ? (_op66 ? Imm16() : Imm32S()) : Imm8());
                        return Done(ins, start, name, $"{m}{imm}");
                    }
                case 0xFE: case 0xFF:
                    {
                        var (m, reg) = ModRM();
                        switch (reg)
                        {
                            case 0: return Done(ins, start, "inc", m);
                            case 1: return Done(ins, start, "dec", m);
                            case 2: return Done(ins, start, "call", m, InsGroup.Call);
                            case 4: return Done(ins, start, "jmp", m, InsGroup.Jump);
                            case 6: return Done(ins, start, "push", m, InsGroup.Push);
                            default: return Db(ins, start);
                        }
                    }
                case 0x0F:
                    return Decode0F(ins, va, start);
                default:
                    return Db(ins, start);
            }
        }
        catch
        {
            return new Instruction { Address = va, Size = 1, Mnemonic = "db", Operands = $"0x{code[Math.Min(start, code.Length - 1)]:X2}" };
        }
    }

    private Instruction Decode0F(Instruction ins, ulong va, int start)
    {
        if (_pos >= _end) return Db(ins, start);
        int op = _code[_pos++];

        switch (op)
        {
            case 0x05: return Done(ins, start, "syscall", "", InsGroup.Syscall);
            case 0x0B: return Done(ins, start, "ud2", "", InsGroup.Priv);
            case 0x1E when _rep: { ModRM(); return Done(ins, start, "endbr64", ""); }
            case 0x1F: { var (m, _) = ModRM(); return Done(ins, start, "nop", m, InsGroup.Nop); }
            case 0x31: return Done(ins, start, "rdtsc", "");
            case 0xA2: return Done(ins, start, "cpuid", "");
            case >= 0x10 and <= 0x17:
                {
                    var (m, reg) = ModRM();
                    string name = (op, _rep, _repne, _op66) switch
                    {
                        (0x10, true, _, _) or (0x11, true, _, _) => "movss",
                        (0x10, _, true, _) or (0x11, _, true, _) => "movsd",
                        (0x12, _, _, _) or (0x13, _, _, _) => "movlps",
                        (0x16, _, _, _) or (0x17, _, _, _) => "movhps",
                        (0x10, _, _, true) or (0x11, _, _, true) => "movupd",
                        _ => "movups"
                    };
                    if (op == 0x11) return Done(ins, start, name, $"{m}, {Xmm(reg)}");
                    return Done(ins, start, name, $"{Xmm(reg)}, {m}");
                }
            case >= 0x28 and <= 0x2F:
                {
                    var (m, reg) = ModRM();
                    string name = op switch
                    {
                        0x28 or 0x29 => _op66 ? "movapd" : "movaps",
                        0x2A => "cvtsi2ss",
                        0x2B => "movntps",
                        0x2C => "cvttss2si",
                        0x2D => "cvtss2si",
                        0x2E => "ucomiss",
                        0x2F => "comiss",
                        _ => "?"
                    };
                    if (op == 0x29) return Done(ins, start, name, $"{m}, {Xmm(reg)}");
                    return Done(ins, start, name, $"{Xmm(reg)}, {m}");
                }
            case 0x38 or 0x3A:
                {
                    if (_pos >= _end) return Db(ins, start);
                    int op3 = _code[_pos++];
                    var (m, reg) = ModRM();
                    string name = (op, op3) switch
                    {
                        (0x38, 0x00) => "pshufb",
                        (0x38, 0x40) => "pmulld",
                        (0x3A, 0x0F) => "palignr",
                        (0x3A, 0x14) => "pextrb",
                        (0x3A, 0x16) => "pextrd",
                        (0x3A, 0x20) => "pinsrb",
                        (0x3A, 0x22) => "pinsrd",
                        _ => "sse3op"
                    };
                    if (op == 0x3A) Imm8();
                    return Done(ins, start, name, $"{Xmm(reg)}, {m}");
                }
            case >= 0x40 and <= 0x4F:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "cmov" + CcName(op - 0x40), $"{RegName(reg, Wide())}, {m}");
                }
            case >= 0x50 and <= 0x5F:
                {
                    var (m, reg) = ModRM();
                    string[] packed = { "movaps", "movaps", "cvtps2pd", "cvtpd2ps", "cvtsd2si", "cvtsi2sd", "cvtdq2ps", "cvtps2dq", "movaps", "movaps", "addps", "mulps", "cvtps2pd", "cvtpd2ps", "subps", "divps" };
                    string[] scalar = { "movss", "movss", "cvtss2sd", "cvtsd2ss", "cvtss2sd", "cvtsd2ss", "cvtdq2ps", "cvtps2dq", "movss", "movss", "addss", "mulss", "cvtss2sd", "cvtsd2ss", "subss", "divss" };
                    var nm = _op66 ? scalar[op - 0x50] : (_rep || _repne) ? scalar[op - 0x50] : packed[op - 0x50];
                    if (op is 0x50 or 0x51) nm = "movaps";
                    return Done(ins, start, nm, $"{Xmm(reg)}, {m}");
                }
            case 0x6E:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, _op66 ? "movq" : "movd", $"{Xmm(reg)}, {m}");
                }
            case 0x6F:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, _op66 ? "movdqa" : "movq", $"{Xmm(reg)}, {m}");
                }
            case 0x70:
                {
                    var (m, reg) = ModRM();
                    string imm = Imm8();
                    return Done(ins, start, _op66 ? "pshufd" : "pshufw", $"{Xmm(reg)}, {m}, {imm}");
                }
            case 0x7E:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, _op66 ? "movq" : "movd", $"{m}, {Xmm(reg)}");
                }
            case 0x7F:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, _op66 ? "movdqa" : "movq", $"{m}, {Xmm(reg)}");
                }
            case >= 0x80 and <= 0x8F:
                {
                    long rel = Imm32L();
                    ulong t = va + (ulong)(_pos - start) + (ulong)rel;
                    return Done(ins, start, "j" + CcName(op - 0x80), $"0x{t:X}", InsGroup.CondJump, t, rel);
                }
            case >= 0x90 and <= 0x9F:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "set" + CcName(op - 0x90), m);
                }
            case 0xAF:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "imul", $"{RegName(reg, Wide())}, {m}");
                }
            case 0xB0: case 0xB1:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "cmpxchg", $"{m}, {RegName(reg, op == 0xB1)}");
                }
            case 0xB6: case 0xB7:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "movzx", $"{RegName(reg, op == 0xB7 && Wide())}, {m}", InsGroup.Mov);
                }
            case 0xBA:
                {
                    var (m, reg) = ModRM();
                    string imm = Imm8();
                    return Done(ins, start, reg switch { 4 => "bt", 5 => "bts", 6 => "btr", 7 => "btc", _ => "grp8" }, $"{m}, {imm}");
                }
            case 0xBB: case 0xBC: case 0xBD:
                {
                    var (m, reg) = ModRM();
                    string nm = op switch { 0xBB => "btc", 0xBC => "bsf", 0xBD => "bsr", _ => "?" };
                    return Done(ins, start, nm, $"{RegName(reg, Wide())}, {m}");
                }
            case 0xBE: case 0xBF:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "movsx", $"{RegName(reg, op == 0xBF && Wide())}, {m}", InsGroup.Mov);
                }
            case 0xC0: case 0xC1:
                {
                    var (m, reg) = ModRM();
                    return Done(ins, start, "xadd", $"{m}, {RegName(reg, op == 0xC1)}");
                }
            case >= 0xC8 and <= 0xCF:
                return Done(ins, start, "bswap", RegName(op - 0xC8, true));
            default:
                return Db(ins, start);
        }
    }

    private Instruction Done(Instruction ins, int start, string mnem, string ops, InsGroup group = InsGroup.Normal,
        ulong target = 0, long imm = long.MinValue)
    {
        int len = Math.Max(_pos - start, 1);
        var bytes = new byte[len];
        Array.Copy(_code, start, bytes, 0, Math.Min(len, _code.Length - start));
        ins.Size = len;
        ins.Mnemonic = mnem;
        ins.Operands = ops;
        ins.Group = group;
        if (target != 0) ins.Target = target;
        if (imm != long.MinValue) ins.Immediate = imm;
        if (_rep) ins.Mnemonic = "rep " + ins.Mnemonic;
        else if (_repne) ins.Mnemonic = "repne " + ins.Mnemonic;
        else if (_lock) ins.Mnemonic = "lock " + ins.Mnemonic;
        return ins;
    }

    private Instruction Db(Instruction ins, int start)
    {
        _pos = start + 1;
        return Done(ins, start, "db", $"0x{_code[Math.Min(start, _code.Length - 1)]:X2}");
    }

    private Instruction MakeNop(ulong va, int start, int len)
        => new() { Address = va, Size = Math.Max(len, 1), Mnemonic = "nop" };

    private int Need(int n)
    {
        if (_pos + n > _end) throw new IndexOutOfRangeException();
        return _pos;
    }

    private string Imm8() { int p = Need(1); byte b = _code[p]; _pos++; return $"0x{b:X2}"; }
    private string Imm8S() { int p = Need(1); sbyte b = (sbyte)_code[p]; _pos++; return b < 0 ? $"-0x{-b:X}" : $"0x{b:X}"; }
    private long Imm8SL() { int p = Need(1); sbyte b = (sbyte)_code[p]; _pos++; return b; }
    private string Imm16() { int p = Need(2); ushort v = (ushort)(_code[p] | (_code[p + 1] << 8)); _pos += 2; return $"0x{v:X}"; }
    private long Imm16L() { int p = Need(2); long v = _code[p] | (_code[p + 1] << 8); _pos += 2; return v; }

    private string Imm32S()
    {
        int p = Need(4);
        int v = _code[p] | (_code[p + 1] << 8) | (_code[p + 2] << 16) | (_code[p + 3] << 24);
        _pos += 4;
        return v < 0 ? $"-0x{(uint)-v:X}" : $"0x{v:X}";
    }

    private long Imm32L()
    {
        int p = Need(4);
        int v = _code[p] | (_code[p + 1] << 8) | (_code[p + 2] << 16) | (_code[p + 3] << 24);
        _pos += 4;
        return v;
    }

    private string Imm64()
    {
        int p = Need(8);
        ulong v = 0; for (int i = 7; i >= 0; i--) v = (v << 8) | _code[p + i];
        _pos += 8;
        return $"0x{v:X}";
    }

    private int RexB() => RexBits & 1;
    /// <summary>Register operand is at least 32-bit wide (64-bit when REX.W).</summary>
    private bool Wide() => true;

    private string Acc(bool wide) => wide && _64 && RexW ? "rax" : wide ? "eax" : "al";

    private static readonly string[] R64 = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi" };
    private static readonly string[] R32 = { "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi" };
    private static readonly string[] R16 = { "ax", "cx", "dx", "bx", "sp", "bp", "si", "di" };
    private static readonly string[] R8 = { "al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil" };
    private static readonly string[] R8L = { "al", "cl", "dl", "bl", "ah", "ch", "dh", "bh" };

    private string Reg64(int i)
    {
        int idx = i | (RexBits & 1);
        if (_64 && RexW) return R64[idx];
        if (_op66) return R16[idx];
        return R32[idx];
    }

    /// <summary>push/pop default to 64-bit in long mode (no REX.W needed).</summary>
    private string RegStack(int i)
    {
        int idx = i | (RexBits & 1);
        if (_64 && !_op66) return R64[idx];
        if (_op66) return R16[idx];
        return R32[idx];
    }

    private string Reg8(int i)
    {
        int idx = i | (RexBits & 1);
        return _64 ? R8[idx] : (idx < 8 ? R8L[idx] : R8[idx - 8]);
    }

    private string RegName(int i, bool wide)
    {
        int idx = i | ((RexBits >> 2) & 1);
        if (wide && _64 && RexW) return R64[idx];
        if (_op66) return R16[idx];
        if (wide) return R32[idx];
        return R8L[idx & 7];
    }

    private string Xmm(int i) => $"xmm{i | ((RexBits >> 2) & 1)}";

    private (string text, int reg) ModRM()
    {
        int p = Need(1);
        byte m = _code[p];
        int mod = m >> 6, reg = (m >> 3) & 7, rm = m & 7;
        _pos = p + 1;

        if (mod == 3)
        {
            // v1.0 fix: mod==3 must still have consumed the byte above (position advanced).
            return (RegName(rm, Wide()), reg);
        }
        return (ModRMMem(mod, rm), reg);
    }

    private string MemOnly()
    {
        var (m, _) = ModRM();
        return m;
    }

    private (string, int) ModRM2()
    {
        var (m, reg) = ModRM();
        return (m, reg);
    }

    private string ModRMMem(int mod, int rm)
    {
        string sizePfx = _op66 ? "word ptr" : (_64 && RexW) ? "qword ptr" : "dword ptr";

        string sibPart = "";
        string dispText = "";
        string baseReg;
        bool ripRelative = false;

        if (_64 && !_addr67)
        {
            if (mod == 0 && (rm & 7) == 5)
            {
                long disp = Imm32L();
                dispText = disp >= 0 ? $"+0x{disp:X}" : $"-0x{-(long)disp:X}";
                baseReg = "rip";
                ripRelative = true;
            }
            else
            {
                int actualRm = rm | (RexBits & 1);
                if ((rm & 7) == 4)
                {
                    int sp = Need(1); byte sib = _code[sp]; _pos++;
                    int scale = sib >> 6, index = (sib >> 3) & 7, bse = sib & 7;
                    int bIdx = bse | (RexBits & 1);
                    int iIdx = index | ((RexBits >> 1) & 1);
                    baseReg = bIdx == 5 && mod == 0 ? "" : R64[bIdx];
                    if (baseReg == "") { long d = Imm32L(); dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}"; }
                    if (!(iIdx == 4 && scale == 0))
                        sibPart = $"+{R64[iIdx]}*{(1 << scale)}";
                }
                else baseReg = R64[actualRm];

                if (mod == 1) { long d = Imm8SL(); dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}"; }
                else if (mod == 2) { long d = Imm32L(); dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}"; }
            }
        }
        else
        {
            if (mod == 0 && rm == 5)
            {
                long d = Imm32L();
                dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}";
                baseReg = "";
            }
            else
            {
                if (rm == 4)
                {
                    int sp = Need(1); byte sib = _code[sp]; _pos++;
                    int scale = sib >> 6, index = (sib >> 3) & 7, bse = sib & 7;
                    baseReg = bse == 5 && mod == 0 ? "" : R32[bse];
                    if (baseReg == "") { long d = Imm32L(); dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}"; }
                    if (!(index == 4 && scale == 0)) sibPart = $"+{R32[index]}*{(1 << scale)}";
                }
                else baseReg = R32[rm];

                if (mod == 1) { long d = Imm8SL(); dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}"; }
                else if (mod == 2) { long d = Imm32L(); dispText = d >= 0 ? $"+0x{d:X}" : $"-0x{-(long)d:X}"; }
            }
        }

        string body;
        if (ripRelative) body = $"[{baseReg}{dispText}]";
        else if (baseReg.Length > 0) body = $"[{baseReg}{sibPart}{dispText}]";
        else
        {
            var inner = sibPart.Length > 0 ? sibPart.TrimStart('+') : dispText.TrimStart('+');
            body = $"[{inner}]";
        }
        return $"{sizePfx} {body}";
    }

    private static string CcName(int c) => c switch
    {
        0 => "o", 1 => "no", 2 => "b", 3 => "ae", 4 => "e", 5 => "ne", 6 => "be", 7 => "a",
        8 => "s", 9 => "ns", 10 => "p", 11 => "np", 12 => "l", 13 => "ge", 14 => "le", 15 => "g",
        _ => "??"
    };

    private static string ShiftName(int reg) => reg switch
    {
        0 => "rol", 1 => "ror", 2 => "rcl", 3 => "rcr", 4 => "shl", 5 => "shr", 6 => "shl", 7 => "sar", _ => "?"
    };

    private static string Grp1Name(int reg) => reg switch
    {
        0 => "add", 1 => "or", 2 => "adc", 3 => "sbb", 4 => "and", 5 => "sub", 6 => "xor", 7 => "cmp", _ => "?"
    };
}
