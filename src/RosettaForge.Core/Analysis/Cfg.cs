using RosettaForge.Core.Ir;
using RosettaForge.Core.Disasm;

namespace RosettaForge.Core.Analysis;

public sealed class BasicBlock
{
    public int Id;
    public ulong Start, End;
    public List<Instruction> Instructions = new();
    public List<BasicBlock> Succs = new();      // for CondJump: [fallthrough, target]
    public List<BasicBlock> Preds = new();
    public PExpr? Cond;                          // set by lifter: true => jump to Target
    public BasicBlock? Target => IsCond && Succs.Count == 2 ? Succs[1] : null;
    public BasicBlock? Fall => IsCond && Succs.Count == 2 ? Succs[0] : (Succs.Count == 1 ? Succs[0] : null);
    public bool IsCond;
    public bool IsRet;
    public bool EndsInCall;
    public ulong RetAddress;
    public PExpr? RetValue;

    public override string ToString() => $"bb{Id}@0x{Start:X}";
}

public sealed class ControlFlowGraph
{
    public List<BasicBlock> Blocks = new();
    public BasicBlock Entry = null!;
    public Dictionary<ulong, BasicBlock> ByAddress = new();
    public List<BasicBlock> Exits = new();

    public static ControlFlowGraph Build(IList<Instruction> ins, ulong entryVa)
    {
        var cfg = new ControlFlowGraph();
        if (ins.Count == 0) return cfg;

        // address -> index
        var idx = new Dictionary<ulong, int>(ins.Count);
        for (int i = 0; i < ins.Count; i++) idx[ins[i].Address] = i;

        // leaders
        var leaders = new HashSet<int> { 0 };
        int entryIdx = 0;
        if (idx.TryGetValue(entryVa, out int e)) entryIdx = e;
        leaders.Add(entryIdx);

        for (int i = 0; i < ins.Count; i++)
        {
            var t = ins[i];
            bool isJump = t.Group is InsGroup.Jump or InsGroup.CondJump;
            bool isRet = t.Group == InsGroup.Ret;
            if (isJump && idx.ContainsKey(t.Target)) leaders.Add(idx[t.Target]);
            if (isJump || isRet)
            {
                if (i + 1 < ins.Count) leaders.Add(i + 1);
            }
        }

        var sorted = leaders.OrderBy(x => x).ToList();
        for (int bi = 0; bi < sorted.Count; bi++)
        {
            int start = sorted[bi];
            int end = bi + 1 < sorted.Count ? sorted[bi + 1] : ins.Count;
            var bb = new BasicBlock
            {
                Id = bi,
                Start = ins[start].Address,
                End = ins[end - 1].End
            };
            for (int i = start; i < end; i++) bb.Instructions.Add(ins[i]);
            cfg.Blocks.Add(bb);
            cfg.ByAddress[bb.Start] = bb;
        }

        cfg.Entry = cfg.ByAddress[ins[entryIdx].Address];

        // succs
        foreach (var b in cfg.Blocks)
        {
            var last = b.Instructions[^1];
            BasicBlock? Fall() => cfg.ByAddress.TryGetValue(last.End, out var f) && f.Start >= b.Start ? f : null;
            BasicBlock? Tgt() => cfg.ByAddress.TryGetValue(last.Target, out var t) ? t : null;

            switch (last.Group)
            {
                case InsGroup.CondJump:
                {
                    // x86/arm64 text encodes target as "0x..."; fallthrough is next block
                    b.IsCond = true;
                    var f = Fall();
                    var t = Tgt();
                    if (t == null && idx.ContainsKey(last.Target))
                        t = cfg.ByAddress.Values.FirstOrDefault(x => x.Start == last.Target);
                    if (f != null) b.Succs.Add(f);
                    if (t != null && t != f) b.Succs.Add(t);
                    else if (t == null) { /* jump out of function: only fallthrough */ }
                    break;
                }
                case InsGroup.Jump:
                {
                    var t = Tgt();
                    if (t != null) b.Succs.Add(t);
                    break;
                }
                case InsGroup.Ret:
                    b.IsRet = true;
                    b.RetAddress = last.End;
                    break;
                default:
                {
                    var f = Fall();
                    if (f != null && f != b) b.Succs.Add(f);
                    else if (last.Group == InsGroup.Call && f == null) { }
                    break;
                }
            }
        }

        foreach (var b in cfg.Blocks)
            foreach (var s in b.Succs.Distinct())
                s.Preds.Add(b);

        cfg.Exits = cfg.Blocks.Where(b => b.IsRet || b.Succs.Count == 0).ToList();
        return cfg;
    }

    public HashSet<BasicBlock> Reachable()
    {
        var seen = new HashSet<BasicBlock>();
        var stack = new Stack<BasicBlock>();
        stack.Push(Entry);
        while (stack.Count > 0)
        {
            var b = stack.Pop();
            if (!seen.Add(b)) continue;
            foreach (var s in b.Succs) stack.Push(s);
        }
        return seen;
    }

    /// <summary>Iterative dominator sets (fine for function-sized graphs).</summary>
    public Dictionary<BasicBlock, HashSet<BasicBlock>> Dominators()
    {
        var reach = Reachable();
        var dom = new Dictionary<BasicBlock, HashSet<BasicBlock>>();
        foreach (var b in Blocks)
        {
            dom[b] = reach.Contains(b) ? new HashSet<BasicBlock>(Blocks) : new HashSet<BasicBlock>();
        }
        dom[Entry] = new HashSet<BasicBlock> { Entry };

        bool changed = true;
        while (changed)
        {
            changed = false;
            foreach (var b in Blocks)
            {
                if (b == Entry || !reach.Contains(b)) continue;
                var newDom = new HashSet<BasicBlock>(Blocks);
                var preds = b.Preds.Where(reach.Contains).ToList();
                if (preds.Count > 0)
                {
                    newDom = new HashSet<BasicBlock>(dom[preds[0]]);
                    for (int i = 1; i < preds.Count; i++) newDom.IntersectWith(dom[preds[i]]);
                }
                newDom.Add(b);
                if (!newDom.SetEquals(dom[b])) { dom[b] = newDom; changed = true; }
            }
        }
        return dom;
    }

    public bool Dominates(Dictionary<BasicBlock, HashSet<BasicBlock>> dom, BasicBlock a, BasicBlock b)
        => dom.TryGetValue(b, out var s) && s.Contains(a);
}
