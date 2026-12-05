using RosettaForge.Core.Ir;
namespace RosettaForge.Core.Analysis;

/// <summary>
/// Region-based CFG structurer: converts per-block straight-line IR into
/// structured statements (if/else, while, do-while, infinite loops with break).
/// Irreducible regions fall back to labels + goto.
/// </summary>
public sealed class Structurer
{
    private readonly ControlFlowGraph _cfg;
    private readonly Dictionary<int, List<PStmt>> _blockStmts;
    private readonly Dictionary<BasicBlock, HashSet<BasicBlock>> _dom;
    private readonly HashSet<BasicBlock> _reach;

    private readonly HashSet<BasicBlock> _emitted = new();
    private readonly Dictionary<BasicBlock, string> _labels = new();
    private readonly HashSet<BasicBlock> _labelNeeded = new();
    private readonly HashSet<BasicBlock> _pendingForward = new();
    private readonly List<PStmt> _out = new();

    private sealed class LoopCtx
    {
        public HashSet<BasicBlock> Body = new();
        public BasicBlock Header = null!;
        public bool IsDoWhile;
    }

    public Structurer(ControlFlowGraph cfg, Dictionary<int, List<PStmt>> blockStmts)
    {
        _cfg = cfg;
        _blockStmts = blockStmts;
        _dom = cfg.Dominators();
        _reach = cfg.Reachable();

        foreach (var b in _cfg.Blocks)
        {
            foreach (var s in b.Succs)
            {
                if (s.Start <= b.Start && _reach.Contains(s)) _labelNeeded.Add(s);
            }
        }
    }

    public List<PStmt> Structure()
    {
        if (_cfg.Blocks.Count == 0) return new List<PStmt>();
        EmitInto(_out, _cfg.Entry, new HashSet<BasicBlock>(), null);
        return _out;
    }

    // ------------------------------------------------------------------ core

    private void EmitInto(List<PStmt> sink, BasicBlock? entry, HashSet<BasicBlock> stop, LoopCtx? loop)
    {
        var cur = entry;
        var guard = 0;
        bool first = true;
        while (cur != null && guard++ < 100000)
        {
            if (!first && (stop.Contains(cur) || _emitted.Contains(cur)))
            {
                if (loop != null && cur == loop.Header)
                    sink.Add(new PContinue());
                else
                    sink.Add(Goto(cur));
                return;
            }
            first = false;

            var body = DetectLoop(cur, stop);
            if (body != null)
            {
                StructureLoop(sink, cur, body, stop);
                cur = LoopExitTarget(cur, body, stop);
                continue;
            }

            _emitted.Add(cur);
            AppendBlock(sink, cur);

            if (cur.IsRet)
            {
                sink.Add(new PReturn(cur.RetValue));
                return;
            }

            if (cur.IsCond)
            {
                var t = cur.Target;
                var f = cur.Fall;
                if (t == null)
                {
                    if (loop != null && f != null && !loop.Body.Contains(f))
                    {
                        sink.Add(new PIf(cur.Cond!, new List<PStmt> { new PBreak() }));
                        return;
                    }
                    cur = f;
                    continue;
                }

                bool tOutside = loop != null && !loop.Body.Contains(t);
                bool fOutside = loop != null && f != null && !loop.Body.Contains(f);

                if (tOutside && !fOutside)
                {
                    sink.Add(new PIf(cur.Cond!, new List<PStmt> { new PBreak() }));
                    cur = f;
                    continue;
                }
                if (fOutside && !tOutside && f != null)
                {
                    sink.Add(new PIf(new PUn("!", cur.Cond!), new List<PStmt> { new PBreak() }));
                    cur = t;
                    continue;
                }
                if (tOutside && fOutside)
                {
                    sink.Add(new PIf(cur.Cond!, new List<PStmt> { new PBreak() }));
                    sink.Add(new PBreak());
                    return;
                }

                var join = NearestJoin(t, f, stop);
                if (join != null)
                {
                    var innerStop = new HashSet<BasicBlock>(stop) { join };
                    var thenS = new List<PStmt>();
                    var elseS = new List<PStmt>();
                    EmitInto(thenS, t, innerStop, loop);
                    if (f != null && f != join) EmitInto(elseS, f, innerStop, loop);

                    if (IsConst(cur.Cond!, true))
                    {
                        sink.AddRange(thenS);
                    }
                    else if (thenS.Count == 0 && elseS.Count > 0)
                    {
                        sink.Add(new PIf(new PUn("!", cur.Cond!), elseS));
                    }
                    else
                    {
                        sink.Add(new PIf(cur.Cond!, thenS, elseS.Count > 0 ? elseS : null));
                    }
                    cur = join;
                    continue;
                }
                else
                {
                    var thenS = new List<PStmt>();
                    EmitInto(thenS, t, new HashSet<BasicBlock>(stop), loop);
                    sink.Add(new PIf(cur.Cond!, thenS));
                    cur = f;
                    continue;
                }
            }

            var nxt = cur.Succs.Count == 1 ? cur.Succs[0] : null;
            if (nxt == null) return;
            if (loop != null && !loop.Body.Contains(nxt))
            {
                sink.Add(new PBreak());
                return;
            }
            cur = nxt;
        }
    }

    private readonly HashSet<BasicBlock> _structuring = new();

    private void StructureLoop(List<PStmt> sink, BasicBlock header, HashSet<BasicBlock> body, HashSet<BasicBlock> stop)
    {
        if (!_structuring.Add(header)) return; // re-entrancy guard
        try
        {
            StructureLoopInner(sink, header, body, stop);
        }
        finally
        {
            _structuring.Remove(header);
        }
    }

    private void StructureLoopInner(List<PStmt> sink, BasicBlock header, HashSet<BasicBlock> body, HashSet<BasicBlock> stop)
    {
        var ctx = new LoopCtx { Body = body, Header = header };

        // stop set for body structuring: everything outside the body + header
        var bodyStop = new HashSet<BasicBlock>(stop);
        foreach (var b in _cfg.Blocks) if (!body.Contains(b)) bodyStop.Add(b);
        bodyStop.Add(header);

        bool headerIsCond = header.IsCond && header.Target != null && header.Fall != null;
        bool headerTestExits = headerIsCond &&
            (!body.Contains(header.Target!) || !body.Contains(header.Fall!));

        var latches = header.Preds.Where(p => body.Contains(p) && _reach.Contains(p) && p != header).ToList();
        var testLatch = latches.FirstOrDefault(p => p.IsCond && p.Target != null && p.Fall != null &&
            (!body.Contains(p.Target!) || !body.Contains(p.Fall!)));

        if (headerTestExits)
        {
            var hdrStmts = _blockStmts.TryGetValue(header.Id, out var hs)
                ? hs.Where(s => !(s is PExprStmt pe && pe.Expr is PCall pc && pc.CalleeName == "__asm__")).ToList()
                : new List<PStmt>();

            if (hdrStmts.Count > 0)
            {
                // Header carries real computation (e.g. i--) before the test:
                // faithful form is  while (true) { <hdr>; if (breakCond) break; <body> }
                EmitHeaderLabel(sink, header);
                _emitted.Add(header);

                // break happens on the header edge that LEAVES the loop body
                bool targetExits = !body.Contains(header.Target!);
                PExpr breakCond = targetExits ? header.Cond! : new PUn("!", header.Cond!);

                var bodyS = new List<PStmt>();
                bodyS.AddRange(hdrStmts);
                bodyS.Add(new PIf(breakCond, new List<PStmt> { new PBreak() }));
                EmitInto(bodyS, targetExits ? header.Fall! : header.Target!, bodyStop, ctx);
                sink.Add(new PWhile { Infinite = true, Body = bodyS });
                return;
            }

            // clean while (cond) — header block only computes the test
            EmitHeaderProlog(sink, header);

            BasicBlock inSide2;
            PExpr whileCond;
            if (!body.Contains(header.Target!))
            {
                inSide2 = header.Fall!;
                whileCond = new PUn("!", header.Cond!);
            }
            else
            {
                inSide2 = header.Target!;
                whileCond = header.Cond!;
            }

            var bodyS2 = new List<PStmt>();
            EmitInto(bodyS2, inSide2, bodyStop, ctx);
            sink.Add(new PWhile { Cond = whileCond, Body = bodyS2 });
            return;
        }

        if (testLatch != null && latches.All(l => l == testLatch))
        {
            // do { ... } while (cond)   — mark header emitted BEFORE structuring so the
            // inner DetectLoop cannot re-select this same loop for the entry block.
            _emitted.Add(header);
            var bodyS = new List<PStmt>();
            EmitInto(bodyS, header, bodyStop, ctx);
            var cond = testLatch.Cond!;
            var condUse = testLatch.Target == header ? cond : new PUn("!", cond);
            sink.Add(new PWhile { Cond = condUse, Body = bodyS, DoWhile = true });
            return;
        }

        // infinite loop; internal exits become break/gotos
        _emitted.Add(header);
        var infBody = new List<PStmt>();
        EmitInto(infBody, header, bodyStop, ctx);
        sink.Add(new PWhile { Infinite = true, Body = infBody });
    }

    private void EmitHeaderLabel(List<PStmt> sink, BasicBlock header)
    {
        if (_labelNeeded.Contains(header) || _pendingForward.Contains(header))
        {
            sink.Add(new PLabel(LabelOf(header)));
            _pendingForward.Remove(header);
        }
    }

    private void EmitHeaderProlog(List<PStmt> sink, BasicBlock header)
    {
        if (_labelNeeded.Contains(header) || _pendingForward.Contains(header))
        {
            sink.Add(new PLabel(LabelOf(header)));
            _pendingForward.Remove(header);
        }
        if (_blockStmts.TryGetValue(header.Id, out var stmts))
            sink.AddRange(stmts);
        _emitted.Add(header);
    }

    private BasicBlock? LoopExitTarget(BasicBlock header, HashSet<BasicBlock> body, HashSet<BasicBlock> stop)
    {
        BasicBlock? Consider(BasicBlock? c) =>
            c != null && !body.Contains(c) && !stop.Contains(c) && !_emitted.Contains(c) ? c : null;

        if (header.IsCond && header.Target != null)
        {
            var r = Consider(header.Target) ?? Consider(header.Fall);
            if (r != null) return r;
        }
        foreach (var latch in header.Preds)
        {
            if (!body.Contains(latch) || !_reach.Contains(latch)) continue;
            if (latch.IsCond)
            {
                var r = Consider(latch.Target) ?? Consider(latch.Fall);
                if (r != null) return r;
            }
        }
        foreach (var b in body)
            foreach (var s in b.Succs)
            {
                var r = Consider(s);
                if (r != null) return r;
            }
        return null;
    }

    // ------------------------------------------------------------------ loop detection

    private HashSet<BasicBlock>? DetectLoop(BasicBlock header, HashSet<BasicBlock> stop)
    {
        if (_emitted.Contains(header) || _structuring.Contains(header)) return null;
        var latches = header.Preds.Where(p => _reach.Contains(p) && _dom.TryGetValue(p, out var d) && d.Contains(header)
                                              && !stop.Contains(p) && !_emitted.Contains(p)).ToList();
        if (latches.Count == 0) return null;

        var body = new HashSet<BasicBlock> { header };
        var stack = new Stack<BasicBlock>();
        foreach (var l in latches) stack.Push(l);
        while (stack.Count > 0)
        {
            var b = stack.Pop();
            if (!body.Add(b)) continue;
            foreach (var p in b.Preds)
                if (_reach.Contains(p) && !stop.Contains(p)) stack.Push(p);
        }
        return body;
    }

    // ------------------------------------------------------------------ join search

    private BasicBlock? NearestJoin(BasicBlock? a, BasicBlock? b, HashSet<BasicBlock> avoid)
    {
        if (a == null) return b;
        if (b == null) return a;
        if (a == b) return a;

        var setA = ForwardRegion(a, avoid);
        var setB = ForwardRegion(b, avoid);

        BasicBlock? best = null;
        int bestScore = int.MaxValue;
        foreach (var (cand, da) in setA)
        {
            if (!setB.TryGetValue(cand, out int db)) continue;
            if (cand == a || cand == b) continue;
            if (avoid.Contains(cand)) continue;
            int score = da + db;
            if (score < bestScore) { bestScore = score; best = cand; }
        }
        return best;
    }

    private Dictionary<BasicBlock, int> ForwardRegion(BasicBlock start, HashSet<BasicBlock> avoid)
    {
        var dist = new Dictionary<BasicBlock, int>();
        if (avoid.Contains(start) || _emitted.Contains(start)) return dist;
        dist[start] = 0;
        var queue = new Queue<BasicBlock>();
        queue.Enqueue(start);
        int steps = 0;
        while (queue.Count > 0 && steps++ < 4096)
        {
            var b = queue.Dequeue();
            int d = dist[b];
            if (d >= 96) continue;
            foreach (var s in b.Succs)
            {
                if (dist.ContainsKey(s)) continue;
                if (avoid.Contains(s) || _emitted.Contains(s)) continue;
                dist[s] = d + 1;
                if (s.Preds.Count(p => _reach.Contains(p)) <= 1 || b == start)
                    queue.Enqueue(s);
            }
        }
        return dist;
    }

    // ------------------------------------------------------------------ emit helpers

    private string LabelOf(BasicBlock b)
    {
        if (!_labels.TryGetValue(b, out var lb))
        {
            lb = $"L_{b.Start:X}";
            _labels[b] = lb;
        }
        return lb;
    }

    private void AppendBlock(List<PStmt> sink, BasicBlock b)
    {
        if (_labelNeeded.Contains(b) || _pendingForward.Contains(b))
        {
            sink.Add(new PLabel(LabelOf(b)));
            _pendingForward.Remove(b);
        }
        if (_blockStmts.TryGetValue(b.Id, out var stmts))
            sink.AddRange(stmts);
    }

    private PGoto Goto(BasicBlock target)
    {
        var lb = LabelOf(target);
        if (!_emitted.Contains(target) && !_labelNeeded.Contains(target))
            _pendingForward.Add(target);
        return new PGoto(lb);
    }

    private static bool IsConst(PExpr e, bool val)
        => e is PConst c && !c.IsString && (c.Value != 0) == val;
}
