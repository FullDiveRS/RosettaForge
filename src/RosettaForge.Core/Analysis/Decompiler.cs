using RosettaForge.Core.Binary;
using RosettaForge.Core.Disasm;
using RosettaForge.Core.Ir;
using RosettaForge.Core.Meta;

namespace RosettaForge.Core.Analysis;

public sealed class DecompiledFunction
{
    public string Name = "";
    public ulong Address;
    public ulong Size;
    public PFunction Ir = new();
    public List<Instruction> Disasm = new();
    public string? Error;
    public string SourceNote = "";
}

public sealed class DecompilerOptions
{
    public int MaxFunctions = 4096;
    public int MaxFunctionBytes = 0x20000;
}

public static class Decompiler
{
    public static List<DecompiledFunction> DecompileAll(BinaryFile bin, DecompilerOptions? opt = null, Action<string>? log = null)
    {
        opt ??= new DecompilerOptions();
        var result = new List<DecompiledFunction>();

        try
        {
            if (bin.IsManaged && bin.Meta is CliImage cli)
                result = DecompileManaged(bin, cli, opt, log);
            else
                result = DecompileNative(bin, opt, log);
        }
        catch (Exception ex)
        {
            log?.Invoke(Environment.GetEnvironmentVariable("RF_DEBUG") != null
                ? "decompile failed: " + ex
                : "decompile failed: " + ex.Message);
        }

        return result;
    }

    // ------------------------------------------------------------------ native

    private static List<DecompiledFunction> DecompileNative(BinaryFile bin, DecompilerOptions opt, Action<string>? log)
    {
        var names = new Dictionary<ulong, string>();
        foreach (var f in bin.Functions)
            if (!names.ContainsKey(f.Address))
                names[f.Address] = Sanitize(f.Name);

        var list = bin.Functions
            .GroupBy(f => f.Address)
            .Select(g => g.First())
            .Where(f => f.Address != 0)
            .OrderBy(f => f.Address)
            .Take(opt.MaxFunctions)
            .ToList();

        if (list.Count == 0 && bin.EntryPoint != 0 && bin.Arch is CpuArch.X64 or CpuArch.X86 or CpuArch.Arm64)
        {
            list.Add(new SymbolInfo { Name = "entry_point", Address = bin.EntryPoint, Kind = SymbolKind.Function });
            names[bin.EntryPoint] = "entry_point";
        }

        var windowsCc = bin.Format is BinaryFormat.Pe32 or BinaryFormat.Pe32Plus;
        var outList = new List<DecompiledFunction>();

        for (int i = 0; i < list.Count; i++)
        {
            var sym = list[i];
            ulong start = sym.Address;
            ulong end;

            ulong nextSym = i + 1 < list.Count ? list[i + 1].Address : ulong.MaxValue;
            var sec = bin.SectionOfRva(bin.Format is BinaryFormat.Pe32 or BinaryFormat.Pe32Plus ? start - bin.ImageBase : start);
            ulong secEnd = sec != null ? sec.Va + sec.RawSize : start + 0x1000;

            end = Math.Min(nextSym, secEnd);
            if (end <= start) end = start + 0x40;
            end = Math.Min(end, start + (ulong)opt.MaxFunctionBytes);
            if (sym.Size > 0 && sym.Size < (ulong)opt.MaxFunctionBytes) end = Math.Min(start + sym.Size, end);

            var fn = DecompileNativeFunction(bin, names, start, end, windowsCc, sym.Name);
            outList.Add(fn);
            if (fn.Error != null) log?.Invoke($"{sym.Name}: {fn.Error}");
        }
        return outList;
    }

    public static DecompiledFunction DecompileNativeFunction(BinaryFile bin, Dictionary<ulong, string> names,
        ulong start, ulong end, bool windowsCc, string? knownName)
    {
        var df = new DecompiledFunction { Name = knownName ?? names.GetValueOrDefault(start, $"sub_{start:X}"), Address = start, Size = end - start };
        try
        {
            if (!bin.TryVaToFileOffset(start, out long off))
            {
                df.Error = "address not mapped";
                return df;
            }
            int len = (int)Math.Min(end - start, 1 << 20);
            var code = bin.ReadBytes(off, len);
            if (code.Length == 0) { df.Error = "empty range"; return df; }

            List<Instruction> ins = bin.Arch switch
            {
                CpuArch.X64 => X86Disassembler.DecodeRange(true, code, start),
                CpuArch.X86 => X86Disassembler.DecodeRange(false, code, start),
                CpuArch.Arm64 => Arm64Disassembler.DecodeRange(code, start),
                _ => throw new NotSupportedException($"arch {bin.Arch}")
            };
            if (ins.Count == 0) { df.Error = "no instructions decoded"; return df; }
            df.Disasm = ins;

            var cfg = ControlFlowGraph.Build(ins, start);
            if (cfg.Blocks.Count == 0) { df.Error = "no blocks"; return df; }

            List<PStmt> body;
            List<PVarDecl> locals;
            List<PParam> params_;

            if (bin.Arch == CpuArch.Arm64)
            {
                var lifter = new Arm64Lifter(names);
                lifter.Lift(cfg);
                var st = new Structurer(cfg, new Dictionary<int, List<PStmt>>(lifter.BlockStmts));
                body = st.Structure();
                locals = lifter.Locals;
                params_ = lifter.BuildParams();
            }
            else
            {
                var lifter = new X86Lifter(bin.Arch == CpuArch.X64, windowsCc, names);
                lifter.Lift(cfg);
                var st = new Structurer(cfg, new Dictionary<int, List<PStmt>>(lifter.BlockStmts));
                body = st.Structure();
                locals = lifter.Locals;
                params_ = lifter.BuildParams();
            }

            var pfn = new PFunction
            {
                Name = df.Name,
                Address = start,
                ReturnType = HasReturn(body) ? (bin.Arch == CpuArch.Arm64 ? PType.U64 : PType.U64) : PType.Void,
                Params = params_,
                Body = body,
                Locals = locals,
                CallingConvention = bin.Arch == CpuArch.Arm64 ? "aapcs64" : windowsCc ? "win64" : "sysv64"
            };
            StripFrameNoise(pfn);
            RenameRegisters(pfn, windowsCc);
            df.Ir = pfn;
        }
        catch (Exception ex)
        {
            if (Environment.GetEnvironmentVariable("RF_DEBUG") != null) throw;
            var frame = ex.StackTrace?.Split('\n')
                .Select(l => l.Trim())
                .FirstOrDefault(l => l.Contains("RosettaForge.Core.") && !l.Contains("Decompiler.cs"));
            df.Error = $"{ex.Message}  [{frame ?? ex.GetType().Name}]";
        }
        return df;
    }

    // ------------------------------------------------------------------ frame noise

    /// <summary>Drop standard prologue/epilogue noise: rbp/rsp shuffles and stack-slot spills of frame regs.</summary>
    private static void StripFrameNoise(PFunction fn)
    {
        bool IsFrameReg(PExpr? e) => e is PReg r && r.Reg is "rbp" or "rsp" or "esp" or "ebp";

        List<PStmt> Clean(List<PStmt> list)
        {
            var result = new List<PStmt>(list.Count);
            foreach (var st in list)
            {
                switch (st)
                {
                    case PAssign a when (IsFrameReg(a.Target) || a.Target is PReg tr && tr.IsStackVar) &&
                                         IsFrameReg(a.Value):
                        break; // local = rbp / rbp = rsp / rbp = local
                    case PAssign a when IsFrameReg(a.Target):
                        break; // any write to rbp/rsp
                    case PExprStmt p when p.Expr is PCall c && c.CalleeName == "__asm__" &&
                                          c.Args.Count == 1 && c.Args[0] is PConst pc &&
                                          (pc.Text.StartsWith("leave") || pc.Text.StartsWith("push rbp") || pc.Text.StartsWith("pop rbp")):
                        break;
                    case PIf i:
                        i.Then = Clean(i.Then);
                        if (i.Else != null) i.Else = Clean(i.Else);
                        result.Add(i);
                        break;
                    case PWhile w:
                        w.Body = Clean(w.Body);
                        result.Add(w);
                        break;
                    case PFor f:
                        f.Body = Clean(f.Body);
                        result.Add(f);
                        break;
                    case PBlock bl:
                        bl.Stmts = Clean(bl.Stmts);
                        result.Add(bl);
                        break;
                    default:
                        result.Add(st);
                        break;
                }
            }
            return result;
        }

        fn.Body = Clean(fn.Body);
        // prune unused frame locals (declared but never referenced anymore)
        var used = new HashSet<string>();
        void Collect(IEnumerable<PStmt> list)
        {
            foreach (var st in list)
            {
                switch (st)
                {
                    case PAssign a:
                        foreach (var e in a.Target.SelfAndChildren()) if (e is PReg r1) used.Add(r1.Reg);
                        foreach (var e in a.Value.SelfAndChildren()) if (e is PReg r2) used.Add(r2.Reg);
                        break;
                    case PExprStmt p:
                        foreach (var e in p.Expr.SelfAndChildren()) if (e is PReg r3) used.Add(r3.Reg);
                        break;
                    case PIf i:
                        Collect(i.Then); if (i.Else != null) Collect(i.Else);
                        foreach (var e in i.Cond.SelfAndChildren()) if (e is PReg r4) used.Add(r4.Reg);
                        break;
                    case PWhile w:
                        Collect(w.Body);
                        if (w.Cond != null)
                            foreach (var e in w.Cond.SelfAndChildren()) if (e is PReg r5) used.Add(r5.Reg);
                        break;
                    case PReturn r:
                        if (r.Value != null) foreach (var e in r.Value.SelfAndChildren()) if (e is PReg r6) used.Add(r6.Reg);
                        break;
                }
            }
        }
        Collect(fn.Body);
        fn.Locals.RemoveAll(l => !used.Contains(l.Name));
    }

    private static bool HasReturn(List<PStmt> body)
    {
        foreach (var s in body)
        {
            switch (s)
            {
                case PReturn r when r.Value != null: return true;
                case PIf p:
                    if (HasReturn(p.Then)) return true;
                    if (p.Else != null && HasReturn(p.Else)) return true;
                    break;
                case PWhile w:
                    if (HasReturn(w.Body)) return true;
                    break;
            }
        }
        return false;
    }

    // ------------------------------------------------------------------ managed

    private static List<DecompiledFunction> DecompileManaged(BinaryFile bin, CliImage cli, DecompilerOptions opt, Action<string>? log)
    {
        var outList = new List<DecompiledFunction>();
        int count = 0;
        foreach (var type in cli.Types)
        {
            foreach (var m in type.Methods)
            {
                if (count++ >= opt.MaxFunctions) return outList;
                if (m.FileOffset == 0) continue;
                var df = DecompileManagedFunction(bin, cli, m);
                outList.Add(df);
                if (df.Error != null) log?.Invoke($"{type.FullName}::{m.Name}: {df.Error}");
            }
        }
        return outList;
    }

    public static DecompiledFunction DecompileManagedFunction(BinaryFile bin, CliImage cli, CliMethod m)
    {
        var df = new DecompiledFunction
        {
            Name = $"{m.Owner.FullName}::{m.Name}",
            Address = bin.ImageBase + m.Rva,
            SourceNote = "IL"
        };
        try
        {
            var il = IlLifter.ReadIlBody(bin, m.FileOffset, out var locals, cli);
            if (il.Length == 0) { df.Error = "empty body"; return df; }

            var ins = IlLifter.DecodeIl(il, cli);
            df.Disasm = ins;
            var cfg = ControlFlowGraph.Build(ins, 0);
            if (cfg.Blocks.Count == 0) { df.Error = "no blocks"; return df; }

            // fix block 0 as entry
            cfg.Entry = cfg.Blocks[0];

            var lifter = new IlLifter(cli, m);
            lifter.Lift(cfg, il);
            var st = new Structurer(cfg, new Dictionary<int, List<PStmt>>(lifter.BlockStmts));
            var body = st.Structure();

            var pfn = new PFunction
            {
                Name = df.Name,
                Address = df.Address,
                ReturnType = m.ReturnType.Kind == PTypeKind.Void ? PType.Void : m.ReturnType,
                Params = m.IsStatic
                    ? m.Params
                    : new List<PParam> { new PParam("this", PType.Unknown) }.Concat(m.Params).ToList(),
                Body = body,
                Locals = locals ?? new List<PVarDecl>(),
                CallingConvention = "cil",
                IsVariadic = false
            };
            df.Ir = pfn;
        }
        catch (Exception ex)
        {
            df.Error = ex.Message;
        }
        return df;
    }

    // ------------------------------------------------------------------ rename pass

    private static void RenameRegisters(PFunction fn, bool windowsCc = false)
    {
        // map arg registers to argN names using the ACTUAL calling convention
        var map = new Dictionary<string, string>();
        string[] conv = windowsCc
            ? new[] { "rcx", "rdx", "r8", "r9" }
            : new[] { "rdi", "rsi", "rdx", "rcx", "r8", "r9" };
        for (int i = 0; i < fn.Params.Count && i < conv.Length; i++)
        {
            map[conv[i]] = fn.Params[i].Name;
            map["x" + i] = fn.Params[i].Name;
            map["w" + i] = fn.Params[i].Name;
            map[$"arg{i}"] = fn.Params[i].Name;
        }

        var locals = new HashSet<string>(fn.Locals.Select(l => l.Name));
        int auto = 0;
        void MapExpr(PExpr e)
        {
            if (e is PReg reg)
            {
                if (map.TryGetValue(reg.Reg, out var nm)) { reg.Reg = nm; reg.IsParam = true; }
                else if (reg.Reg is "rax" or "eax" or "x0" or "w0") { reg.Reg = "result"; }
                else if (!locals.Contains(reg.Reg) && !reg.IsStackVar && reg.Reg.StartsWith("r") && reg.Reg.Length <= 3
                         && reg.Reg is not "rbp" and not "rsp" and not "ebp" and not "esp")
                {
                    // callee-saved scratch registers become visible temporaries
                    reg.Reg = $"v_{reg.Reg}";
                }
            }
            else if (e is PCall c && c.Target != null) MapExpr(c.Target);
            else if (e is PCall c2) { foreach (var a in c2.Args) MapExpr(a); }
            else
            {
                foreach (var ch in e.Children.ToArray())
                    MapExpr(ch);
            }
        }
        void MapStmt(PStmt st)
        {
            switch (st)
            {
                case PExprStmt p: MapExpr(p.Expr); break;
                case PVarDecl v:
                    if (v.Init != null) MapExpr(v.Init);
                    break;
                case PAssign a:
                    MapExpr(a.Target); MapExpr(a.Value); break;
                case PIf i:
                    MapExpr(i.Cond);
                    foreach (var x in i.Then) MapStmt(x);
                    if (i.Else != null) foreach (var x in i.Else) MapStmt(x);
                    break;
                case PWhile w:
                    if (w.Cond != null) MapExpr(w.Cond);
                    foreach (var x in w.Body) MapStmt(x);
                    break;
                case PFor f:
                    if (f.Init is PVarDecl vi && vi.Init != null) MapExpr(vi.Init);
                    if (f.Init is PExprStmt pe) MapExpr(pe.Expr);
                    if (f.Cond != null) MapExpr(f.Cond);
                    if (f.Step != null) MapExpr(f.Step);
                    foreach (var x in f.Body) MapStmt(x);
                    break;
                case PReturn r:
                    if (r.Value != null) MapExpr(r.Value);
                    break;
                case PBlock bl:
                    foreach (var x in bl.Stmts) MapStmt(x);
                    break;
                case PSwitch sw:
                    MapExpr(sw.Subject);
                    foreach (var arm in sw.Arms) foreach (var x in arm.Body) MapStmt(x);
                    if (sw.Default != null) foreach (var x in sw.Default) MapStmt(x);
                    break;
            }
        }
        foreach (var st in fn.Body) MapStmt(st);
        _ = auto;
    }

    public static string Sanitize(string name)
    {
        if (string.IsNullOrEmpty(name)) return "sub_unknown";
        var sb = new System.Text.StringBuilder();
        foreach (var c in name)
        {
            if (char.IsLetterOrDigit(c) || c == '_') sb.Append(c);
            else sb.Append('_');
        }
        var s = sb.ToString();
        if (s.Length == 0 || char.IsDigit(s[0])) s = "_" + s;
        return s;
    }
}
