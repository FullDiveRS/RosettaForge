namespace RosettaForge.Core.Disasm;

/// <summary>
/// Self-contained ARM64 (AArch64) disassembler for the common integer instruction set.
/// Branch targets are resolved; unknown encodings emit a raw ".word".
/// </summary>
public sealed class Arm64Disassembler
{
    public static List<Instruction> DecodeRange(byte[] code, ulong baseVa, int maxCount = 200000)
    {
        var list = new List<Instruction>(Math.Min(maxCount, 65536));
        int pos = 0;
        while (pos + 4 <= code.Length && list.Count < maxCount)
        {
            uint insn = (uint)(code[pos] | (code[pos + 1] << 8) | (code[pos + 2] << 16) | (code[pos + 3] << 24));
            list.Add(DecodeOne(baseVa + (ulong)pos, insn, code, pos));
            pos += 4;
        }
        return list;
    }

    public static Instruction DecodeOne(ulong va, uint insn, byte[] code, int pos)
    {
        var bytes = new byte[4];
        Array.Copy(code, pos, bytes, 0, 4);
        var (mnem, ops, group) = Decode(va, insn);
        ulong target = 0;
        if ((group == InsGroup.Call || group == InsGroup.Jump || group == InsGroup.CondJump) &&
            ops.StartsWith("0x", StringComparison.Ordinal))
            ulong.TryParse(ops, System.Globalization.NumberStyles.HexNumber, null, out target);
        return new Instruction
        {
            Address = va,
            Size = 4,
            Mnemonic = mnem,
            Operands = ops,
            Target = target,
            Group = group,
            Bytes = bytes
        };
    }

    private static (string mnemonic, string operands, InsGroup group) Decode(ulong va, uint i)
    {
        // ---- branches (v1.0 mask fixes) --------------------------------------
        // B / BL: bits[31:26] == 00101x (op6 == 0x05 || 0x25)
        if ((i & 0x7C000000) == 0x14000000)
        {
            bool link = (i & 0x80000000) != 0;
            long imm = SignExtend26(i & 0x03FFFFFF) << 2;
            ulong t = va + (ulong)imm;
            return link ? ("bl", $"0x{t:X}", InsGroup.Call) : ("b", $"0x{t:X}", InsGroup.Jump);
        }
        if ((i & 0xFF000010) == 0x54000000)
        {
            long imm = SignExtend19((i >> 5) & 0x7FFFF) << 2;
            ulong t = va + (ulong)imm;
            return ("b." + Cond((int)(i & 0xF)), $"0x{t:X}", InsGroup.CondJump);
        }
        // CBZ / CBNZ mask 0x7E000000 == 0x34000000 (v1.0 fix)
        if ((i & 0x7E000000) == 0x34000000)
        {
            bool sf = (i & 0x80000000) != 0;
            bool nz = (i & 0x01000000) != 0;
            long imm = SignExtend19((i >> 5) & 0x7FFFF) << 2;
            ulong t = va + (ulong)imm;
            return (nz ? "cbnz" : "cbz", $"{X((int)(i & 0x1F), sf)}, 0x{t:X}", InsGroup.CondJump);
        }
        // TBZ / TBNZ mask 0x7E000000 == 0x36000000 (v1.0 fix)
        if ((i & 0x7E000000) == 0x36000000)
        {
            bool nz = (i & 0x01000000) != 0;
            int bit = (int)((((i >> 31) & 1) << 5) | ((i >> 19) & 0x1F));
            long imm = SignExtend14((i >> 5) & 0x3FFF) << 2;
            ulong t = va + (ulong)imm;
            return (nz ? "tbnz" : "tbz", $"{X((int)(i & 0x1F), true)}, #{bit}, 0x{t:X}", InsGroup.CondJump);
        }
        if ((i & 0xFFFFFC1F) == 0xD61F0000) return ("br", X((int)((i >> 5) & 0x1F), true), InsGroup.Jump);
        if ((i & 0xFFFFFC1F) == 0xD63F0000) return ("blr", X((int)((i >> 5) & 0x1F), true), InsGroup.Call);
        if ((i & 0xFFFFFC1F) == 0xD65F0000)
            return ("ret", ((i >> 5) & 0x1F) == 30 ? "" : X((int)((i >> 5) & 0x1F), true), InsGroup.Ret);

        // ---- ADR / ADRP masks (v1.0 fix) -------------------------------------
        if ((i & 0x9F000000) == 0x90000000 || (i & 0x9F000000) == 0x10000000)
        {
            bool adrp = (i & 0x80000000) != 0;
            int rd = (int)(i & 0x1F);
            long immlo = (long)((i >> 29) & 3);
            long immhi = (long)((i >> 5) & 0x7FFFF);
            long imm = immhi << 2 | immlo;
            imm = SignExtend21(imm);
            ulong basePc = adrp ? va & ~0xFFFUL : va;
            ulong t = basePc + (ulong)imm;
            return (adrp ? "adrp" : "adr", $"{X(rd, true)}, 0x{t:X}", InsGroup.Lea);
        }

        // ---- MOV imm family mask 0x7F800000 (v1.0 fix) ------------------------
        if ((i & 0x7F800000) == 0x52800000) // MOVZ
        {
            bool sf = (i & 0x80000000) != 0;
            int hw = (int)((i >> 21) & 3);
            ushort imm = (ushort)((i >> 5) & 0xFFFF);
            return ("movz", $"{X((int)(i & 0x1F), sf)}, #0x{imm:X}{(hw != 0 ? $", lsl #{hw * 16}" : "")}", InsGroup.Mov);
        }
        if ((i & 0x7F800000) == 0x28000000) // MOVN
        {
            bool sf = (i & 0x80000000) != 0;
            int hw = (int)((i >> 21) & 3);
            ushort imm = (ushort)((i >> 5) & 0xFFFF);
            long val = ~((long)imm << (hw * 16));
            if (!sf) val = (int)val;
            ulong shown = sf ? (ulong)val : (uint)val;
            return ("mov", $"{X((int)(i & 0x1F), sf)}, #0x{shown:X}", InsGroup.Mov);
        }
        if ((i & 0x7F800000) == 0x72800000) // MOVK
        {
            bool sf = (i & 0x80000000) != 0;
            int hw = (int)((i >> 21) & 3);
            ushort imm = (ushort)((i >> 5) & 0xFFFF);
            return ("movk", $"{X((int)(i & 0x1F), sf)}, #0x{imm:X}{(hw != 0 ? $", lsl #{hw * 16}" : "")}", InsGroup.Mov);
        }

        // ---- add/sub imm -------------------------------------------------------
        if ((i & 0x1F000000) == 0x11000000)
        {
            bool sf = (i & 0x80000000) != 0, sub = (i & 0x40000000) != 0, s = (i & 0x20000000) != 0;
            int rd = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F);
            uint imm = (i >> 10) & 0xFFF;
            bool sh12 = ((i >> 22) & 1) != 0;
            ulong val = (ulong)imm << (sh12 ? 12 : 0);
            if (!sf) val &= 0xFFFFFFFF;
            string immTxt = $"#0x{val:X}";
            if (sub && s && rd == 31) return ("cmp", $"{X(rn, sf)}, {immTxt}", InsGroup.Normal);
            string mn = sub ? (s ? "subs" : "sub") : (s ? "adds" : "add");
            return (mn, $"{X(rd, sf)}, {X(rn, sf)}, {immTxt}", InsGroup.Normal);
        }

        // ---- add/sub shifted reg -----------------------------------------------
        if ((i & 0x1F200000) == 0x0B000000)
        {
            bool sf = (i & 0x80000000) != 0, sub = (i & 0x40000000) != 0, s = (i & 0x20000000) != 0;
            int rd = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F), rm = (int)((i >> 16) & 0x1F);
            int shiftType = (int)((i >> 22) & 3), amount = (int)((i >> 10) & 0x3F);
            string rhs = X(rm, sf);
            if (amount > 0 || shiftType != 0) rhs += $", {ShiftN(shiftType)} #{amount}";
            if (sub && s && rd == 31) return ("cmp", $"{X(rn, sf)}, {rhs}", InsGroup.Normal);
            string mn = sub ? (s ? "subs" : "sub") : (s ? "adds" : "add");
            return (mn, $"{X(rd, sf)}, {X(rn, sf)}, {rhs}", InsGroup.Normal);
        }

        // ---- logical imm --------------------------------------------------------
        if ((i & 0x1F800000) == 0x12000000)
        {
            bool sf = (i & 0x80000000) != 0;
            int opc = (int)((i >> 29) & 3);
            int rd = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F);
            bool n = ((i >> 22) & 1) != 0;
            long imm = DecodeBitmask(i);
            ulong shown = sf ? (ulong)imm : (uint)imm;
            string mn = (n, opc) switch { (false, 0) => "and", (false, 1) => "orr", (false, 3) => "eor", (true, 0) => "bic", (true, 1) => "orn", (true, 3) => "eon", _ => "?" };
            if (mn == "orr" && rn == 31)
                return ("mov", $"{X(rd, sf)}, #0x{shown:X}", InsGroup.Mov);
            return (mn, $"{X(rd, sf)}, {X(rn, sf)}, #0x{shown:X}", InsGroup.Normal);
        }

        // ---- logical shifted reg -------------------------------------------------
        if ((i & 0x1F000000) == 0x0A000000)
        {
            bool sf = (i & 0x80000000) != 0;
            int opc = (int)((i >> 29) & 3);
            bool n = (i & 0x00200000) != 0;
            int rd = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F), rm = (int)((i >> 16) & 0x1F);
            int shiftType = (int)((i >> 22) & 3), amount = (int)((i >> 10) & 0x3F);
            string rhs = X(rm, sf);
            if (amount > 0) rhs += $", {ShiftN(shiftType)} #{amount}";
            string mn = (n, opc) switch
            {
                (false, 0) => "and", (false, 1) => "orr", (false, 3) => "eor",
                (true, 0) => "bic", (true, 1) => "orn", (true, 3) => "eon",
                _ => "?"
            };
            if (mn == "orr" && rn == 31 && amount == 0 && shiftType == 0)
                return ("mov", $"{X(rd, sf)}, {X(rm, sf)}", InsGroup.Mov);
            if (n && opc == 0 && rd == 31) return ("tst", $"{X(rn, sf)}, {rhs}", InsGroup.Normal);
            return (mn, $"{X(rd, sf)}, {X(rn, sf)}, {rhs}", InsGroup.Normal);
        }

        // ---- shifts (register) ----------------------------------------------------
        if ((i & 0x7FE0FC00) == 0x1AC02000)
        {
            bool sf = (i & 0x80000000) != 0;
            string mn = ((i >> 10) & 3) switch { 0 => "lsl", 1 => "lsr", 2 => "asr", _ => "ror" };
            return (mn, $"{X((int)(i & 0x1F), sf)}, {X((int)((i >> 5) & 0x1F), sf)}, {X((int)((i >> 16) & 0x1F), sf)}", InsGroup.Normal);
        }

        // ---- div / mul --------------------------------------------------------------
        if ((i & 0x7FE0FC00) == 0x1AC00C00)
            return ("sdiv", $"{X((int)(i & 0x1F), true)}, {X((int)((i >> 5) & 0x1F), true)}, {X((int)((i >> 16) & 0x1F), true)}", InsGroup.Normal);
        if ((i & 0x7FE0FC00) == 0x1AC00800)
            return ("udiv", $"{X((int)(i & 0x1F), true)}, {X((int)((i >> 5) & 0x1F), true)}, {X((int)((i >> 16) & 0x1F), true)}", InsGroup.Normal);
        if ((i & 0x1F800000) == 0x1B000000)
        {
            bool sf = (i & 0x80000000) != 0;
            int rd = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F), ra = (int)((i >> 10) & 0x1F), rm = (int)((i >> 16) & 0x1F);
            bool o0 = ((i >> 15) & 1) != 0;
            if (o0) return ra == 31 ? ("mneg", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}", InsGroup.Normal)
                                    : ("msub", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}, {X(ra, sf)}", InsGroup.Normal);
            return ra == 31 ? ("mul", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}", InsGroup.Normal)
                            : ("madd", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}, {X(ra, sf)}", InsGroup.Normal);
        }

        // ---- CSEL / CSINC ------------------------------------------------------------
        if ((i & 0x7FE00C00) == 0x1A800000)
        {
            bool sf = (i & 0x80000000) != 0;
            int rd = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F), rm = (int)((i >> 16) & 0x1F);
            int op2 = (int)((i >> 11) & 1), op = (int)((i >> 10) & 1);
            string cond = Cond((int)((i >> 12) & 0xF));
            if (op2 == 0 && op == 0) return ("csel", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}, {cond}", InsGroup.Normal);
            if (op2 == 0 && op == 1 && rm == 31 && rn == 31)
                return ("cset", $"{X(rd, sf)}, {Invert(cond)}", InsGroup.Normal);
            if (op2 == 1 && op == 1 && rm == 31 && rn == 31)
                return ("csetm", $"{X(rd, sf)}, {Invert(cond)}", InsGroup.Normal);
            if (op2 == 1 && op == 0) return ("csinc", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}, {cond}", InsGroup.Normal);
            return ("cs??", $"{X(rd, sf)}, {X(rn, sf)}, {X(rm, sf)}, {cond}", InsGroup.Normal);
        }

        // ---- loads/stores unsigned imm -------------------------------------------------
        if ((i & 0x3B000000) == 0x39000000 && (i & 0x04800000) == 0x00800000)
        {
            int size = (int)(i >> 30), opc = (int)((i >> 22) & 3);
            int rn = (int)((i >> 5) & 0x1F), rt = (int)(i & 0x1F);
            uint imm = (i >> 10) & 0xFFF;
            uint scaled = imm << size;
            bool load = (opc & 1) != 0;
            string mn = opc == 2 ? "ldrsw" : load ? "ldr" : "str";
            string rnTxt = rn == 31 ? "sp" : X(rn, true);
            string addr = scaled == 0 ? $"[{rnTxt}]" : $"[{rnTxt}, #0x{scaled:X}]";
            return (mn, $"{RegNameFor(rt, size, opc)}, {addr}", load ? InsGroup.Normal : InsGroup.Normal);
        }

        // ---- unscaled / pre-post ----------------------------------------------------------
        if ((i & 0x3B200C00) == 0x38000000)
        {
            int size = (int)(i >> 30), opc = (int)((i >> 22) & 3);
            int rn = (int)((i >> 5) & 0x1F), rt = (int)(i & 0x1F);
            long imm = SignExtend9((i >> 12) & 0x1FF);
            int mode = (int)((i >> 10) & 3);
            bool load = (opc & 1) != 0;
            string mn = load ? "ldur" : "stur";
            string rnTxt = rn == 31 ? "sp" : X(rn, true);
            string addr = mode switch
            {
                2 => $"[{rnTxt}], #0x{imm:X}",
                3 => $"[{rnTxt}, #0x{imm:X}]!",
                _ => $"[{rnTxt}, #0x{imm:X}]"
            };
            return (mn, $"{RegNameFor(rt, size, opc)}, {addr}", InsGroup.Normal);
        }

        // ---- register offset ------------------------------------------------------------------
        if ((i & 0x3B200C00) == 0x38200800)
        {
            int size = (int)(i >> 30), opc = (int)((i >> 22) & 3);
            int rn = (int)((i >> 5) & 0x1F), rt = (int)(i & 0x1F), rm = (int)((i >> 16) & 0x1F);
            bool load = (opc & 1) != 0;
            string rnTxt = rn == 31 ? "sp" : X(rn, true);
            return (load ? "ldr" : "str", $"{RegNameFor(rt, size, opc)}, [{rnTxt}, {X(rm, true)}]", InsGroup.Normal);
        }

        // ---- LDP / STP ---------------------------------------------------------------------------
        if ((i & 0x3B800000) == 0x28000000 && (i & 0x04A00000) != 0x04A00000)
        {
            bool sf = (i & 0x80000000) != 0;
            bool load = (i & 0x00400000) != 0;
            int mode = (int)((i >> 23) & 3);
            long imm = SignExtend7((i >> 15) & 0x7F) << (sf ? 3 : 2);
            int rt = (int)(i & 0x1F), rn = (int)((i >> 5) & 0x1F), rt2 = (int)((i >> 10) & 0x1F);
            string rnTxt = rn == 31 ? "sp" : X(rn, true);
            string addr = mode switch
            {
                1 => $"[{rnTxt}], #0x{imm:X}",
                3 => $"[{rnTxt}, #0x{imm:X}]!",
                _ => $"[{rnTxt}, #0x{imm:X}]"
            };
            return (load ? "ldp" : "stp", $"{X(rt, sf)}, {X(rt2, sf)}, {addr}", InsGroup.Normal);
        }

        // ---- extends / bitfield aliases -------------------------------------------------------------
        if ((i & 0x7FE0FC00) == 0x13001C00) return ("sxtb", $"{X((int)(i & 0x1F), true)}, {W((int)((i >> 5) & 0x1F))}", InsGroup.Normal);
        if ((i & 0x7FE0FC00) == 0x13003C00) return ("sxth", $"{X((int)(i & 0x1F), true)}, {W((int)((i >> 5) & 0x1F))}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x13007C00) return ("sxtw", $"{X((int)(i & 0x1F), true)}, {W((int)((i >> 5) & 0x1F))}", InsGroup.Normal);
        if ((i & 0x7FE0FC00) == 0x53001C00) return ("uxtb", $"{X((int)(i & 0x1F), true)}, {W((int)((i >> 5) & 0x1F))}", InsGroup.Normal);
        if ((i & 0x7FE0FC00) == 0x53003C00) return ("uxth", $"{X((int)(i & 0x1F), true)}, {W((int)((i >> 5) & 0x1F))}", InsGroup.Normal);
        if ((i & 0x7F800000) == 0x13000000)
            return ("sbfm", $"{X((int)(i & 0x1F), true)}, {X((int)((i >> 5) & 0x1F), true)}, #{(i >> 16) & 0x3F}, #{(i >> 10) & 0x3F}", InsGroup.Normal);
        if ((i & 0x7F800000) == 0x53000000)
            return ("ubfm", $"{X((int)(i & 0x1F), true)}, {X((int)((i >> 5) & 0x1F), true)}, #{(i >> 16) & 0x3F}, #{(i >> 10) & 0x3F}", InsGroup.Normal);

        // ---- misc --------------------------------------------------------------------------------------
        if (i == 0xD503201F) return ("nop", "", InsGroup.Nop);
        if ((i & 0xFFE0001F) == 0xD4200000) return ("brk", $"#{(i >> 5) & 0xFFFF}", InsGroup.Priv);
        if (i == 0xD4000001) return ("svc", "#0", InsGroup.Syscall);

        // ---- FP baseline ---------------------------------------------------------------------------------
        if ((i & 0xFFE0FC00) == 0x1E204000) return ("fmov", $"v{(int)(i & 0x1F)}, v{(int)((i >> 5) & 0x1F)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E200800) return ("fmov", $"v{(int)(i & 0x1F)}, {X((int)((i >> 5) & 0x1F), true)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E260000) return ("scvtf", $"v{(int)(i & 0x1F)}, {X((int)((i >> 5) & 0x1F), true)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E380000) return ("fcvtzs", $"{X((int)(i & 0x1F), true)}, v{(int)((i >> 5) & 0x1F)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E602800) return ("fadd", $"v{(int)(i & 0x1F)}, v{(int)((i >> 5) & 0x1F)}, v{(int)((i >> 16) & 0x1F)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E603800) return ("fsub", $"v{(int)(i & 0x1F)}, v{(int)((i >> 5) & 0x1F)}, v{(int)((i >> 16) & 0x1F)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E600800) return ("fmul", $"v{(int)(i & 0x1F)}, v{(int)((i >> 5) & 0x1F)}, v{(int)((i >> 16) & 0x1F)}", InsGroup.Normal);
        if ((i & 0xFFE0FC00) == 0x1E601800) return ("fdiv", $"v{(int)(i & 0x1F)}, v{(int)((i >> 5) & 0x1F)}, v{(int)((i >> 16) & 0x1F)}", InsGroup.Normal);

        return (".word", $"0x{i:X8}", InsGroup.Normal);
    }

    private static string RegNameFor(int rt, int size, int opc) =>
        size == 3 ? X(rt, true) : $"w{rt}";

    private static string X(int r, bool sf) => r == 31 ? (sf ? "xzr" : "wzr") : (sf ? $"x{r}" : $"w{r}");
    private static string W(int r) => r == 31 ? "wzr" : $"w{r}";
    private static string ShiftN(int t) => t switch { 0 => "lsl", 1 => "lsr", 2 => "asr", 3 => "ror", _ => "?" };
    private static string Cond(int c) => c switch
    {
        0 => "eq", 1 => "ne", 2 => "cs", 3 => "cc", 4 => "mi", 5 => "pl", 6 => "vs", 7 => "vc",
        8 => "hi", 9 => "ls", 10 => "ge", 11 => "lt", 12 => "gt", 13 => "le", 14 => "al", _ => "nv"
    };
    private static string Invert(string c) => c switch
    {
        "eq" => "ne", "ne" => "eq", "cs" => "cc", "cc" => "cs", "mi" => "pl", "pl" => "mi",
        "vs" => "vc", "vc" => "vs", "hi" => "ls", "ls" => "hi", "ge" => "lt", "lt" => "ge",
        "gt" => "le", "le" => "gt", _ => c
    };

    private static long SignExtend26(uint v) => (v & 0x2000000) != 0 ? (long)v - 0x4000000 : v;
    private static long SignExtend19(uint v) => (v & 0x40000) != 0 ? (long)v - 0x80000 : v;
    private static long SignExtend21(long v) => (v & 0x100000) != 0 ? v - 0x200000 : v;
    private static long SignExtend14(uint v) => (v & 0x2000) != 0 ? (long)v - 0x4000 : v;
    private static long SignExtend9(uint v) => (v & 0x100) != 0 ? (long)v - 0x200 : v;
    private static long SignExtend7(uint v) => (v & 0x40) != 0 ? (long)v - 0x80 : v;

    private static long DecodeBitmask(uint i)
    {
        int n = (int)((i >> 22) & 1);
        int immr = (int)((i >> 16) & 0x3F);
        int imms = (int)((i >> 10) & 0x3F);
        int len = HighestBit((n << 6) | (~imms & 0x3F));
        if (len < 1) return 0;
        int size = 1 << len;
        int r = immr & (size - 1);
        int s = imms & (size - 1);
        if (s >= size) return 0;
        ulong welem = (1UL << (s + 1)) - 1;
        ulong w = Rol(welem, size, -r);
        if (size == 64) return (long)w;
        long rep = 0;
        for (int e = 0; e < 64 / size; e++) rep |= (long)(w & ((1UL << size) - 1)) << (e * size);
        return rep;
    }

    private static int HighestBit(int v) { int b = -1; for (int i = 0; i < 7; i++) if ((v >> i & 1) != 0) b = i; return b; }
    private static ulong Rol(ulong v, int size, int r)
    {
        r = ((r % size) + size) % size;
        ulong mask = (1UL << size) - 1;
        ulong x = v & mask;
        return ((x << r) | (x >> (size - r))) & mask;
    }
}
