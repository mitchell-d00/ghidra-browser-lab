# Bounded CFG agreement and readable guards — 0.8.0

Parent source: `15411dc755681ee630f68f3cae778c4d7a0897a1` (PR #7, still open at
entry). This is a new stacked slice. It does not rewrite the block-local v1
qualification, resolve the rest of the roadmap, or qualify physical iPad/Pencil.

## What changes

The worker can now carry exact 32/64-bit register constants across **retained,
resolved control-flow edges**. A worklist computes agreement to a fixed point.
Entry registers start unknown. A join retains a constant only if every reachable
predecessor in the retained graph supplies the same full-bank value; missing or
different values remain unknown, with reasons. 32-bit writes still zero-extend
where specified by x86-64/ARM64. Calls, unsupported instructions, partial-register
writes and unmodeled effects still clear facts conservatively.

Unprocessed states are not emitted as final results. Changing loops converge to
unknown; loops that overwrite a register with a stable value can retain it. No
branch is removed from the graph, even when a local guard has a known outcome.
The analysis does not establish reachability, termination or complete function
boundaries for an actual program. Its graph comes from bounded heuristic recovery.

A plain register-held call target can now be derived from agreed incoming
constants as well as local assignments. The candidate records `provenance:
'cfg-agreement'` or `'block-local'`. Only the existing unique, aligned executable
mapping/instruction-boundary checks can queue a function seed. Original unresolved
Capstone references stay visible; queueing is still a candidate, not verification
of a function or signature. No indirect-branch target is silently added as a CFG
edge. Candidate ranking remains an inspectable navigation score, not a probability.

## Comparison and branch display

For supported register/immediate forms, x86 CMP/TEST and ARM64 CMP can describe
local equality/zero tests. JE/JZ/JNE/JNZ, B.EQ/B.NE and ARM64 CBZ/CBNZ can display
their corresponding guard expressions. Operands refer to the values at the
comparison, not whatever a later instruction writes into that register. MOV and
other supported flag-preserving operations keep that local guard; x86 arithmetic
or opaque operations invalidate it. ARM64 non-S arithmetic does not replace flags.
Other condition codes remain `condition(...)`; flags are not propagated between
blocks and no complete flags model is claimed.

Pseudocode includes explicit-width assignments and `merge_agreed_u64(...)` /
`merge_agreed_u32(...)` bindings with predecessor-agreement explanations. Conflicts
are annotated as unknown. These are readable **heuristic IR** constructs, not
recovered or necessarily compilable C, general SSA phi nodes, source types,
parameters, a memory/alias model, or a general decompiler.

## Stops and performance bounds

| Boundary | Result |
| --- | --- |
| Truncated/missing entry or incomplete block coverage | Block-local fallback |
| Unresolved indirect branch | Block-local fallback |
| A branch destination outside the retained graph | Block-local fallback |
| Unmodeled fallthrough out of the recovered range | Block-local fallback |
| Solver work budget reached | **All** cross-block facts discarded; block-local fallback |

The fallback retains decoded rows/local facts and reports its reason. It does not
keep a transient optimistic worklist iteration. Unknown-effect branch forms such
as x86 LOOP clear register facts rather than assuming their implicit writes away.

Bounds remain 64 candidates, 4096 recovery instruction visits, 1024 rows and 128
blocks per candidate, and an 8 MiB file limit. Additional CFG work is capped at
2048 block transfers / 32768 instruction visits per function and 131072 extra
instruction visits shared by the entire recovery request. Final row rendering is
the existing separately bounded pass. `irWorkBudget` records the shared usage;
each function records its solver counts, bounds and status. Import checks bound
those records and reject guard references across blocks or cross-block inputs in
a fallback report. They do not authenticate imported semantic claims.

## Use it on the tablet or through the API

Choose **CFG agreement demo**, Recover functions, then Pseudocode. Its unknown
input chooses two arms that both assign 7; the join retains 7 and ADD produces
12. Select the merge block in the graph to follow file offset 17. References
includes a CFG agreement table with predecessor lists, agreed values and unknown
merges. Guard conditions do not remove either arm.

The existing supported API remains `window.GhidraLab` **1.0.0**:

```js
await GhidraLab.load({
  bytes: [0xb8, 7, 0, 0, 0, 0xeb, 0, 0xc3],
  settings: {architecture: 'x86-64'}
});
const reply = await GhidraLab.recover();
if (!reply.ok) throw Error(reply.error.message);
const candidate = reply.result.functions[0];
console.log(candidate.lifted.dataflow);
console.log((await GhidraLab.pseudocode()).result.text);
```

`functions[].lifted` now has schema `browser-lab-cfg-ir-v2`, while the outer
Capstone report keeps `browser-lab-disassembly-v1` and analysis version 0.8.0.
The reader accepts prior block-local IR v1 archives without recomputing them;
the saved v1 scope/rows remain v1. Old 0.7 readers reject new v2 IR: use this
build or inspect workspace.json/REVIEW.md. Investigation ZIP format stays v2;
full facts, local guards, bindings, conflicts, work counts and source pins travel
in its workspace and readable review. Export/import never executes a guest or
applies a Ghidra edit.

The control surface is **browser local**, not a new MCP/WebSocket service or
embedded WebLLM. Agents need authorized page-JavaScript access. No cross-device
iPad control transport, token-paginated query API or authenticated actor/origin
label scheme is added by this slice. Those are separate API work; see the existing
[API contract](JAVASCRIPT-API.md). The optional localhost Ghidra bridge retains its
separate host role and reviewed dry-run / explicit-apply workflow.

## Evidence and retained boundaries

The pinned [0.7 baseline](cfg-evidence/baseline.json) returned unknown after a
known jump, as its block-local contract required. The new slice retains 7. The
[legacy test stop](cfg-evidence/legacy-expectation-stop.log) records the first run
of the prior producer test that required forgetting at every block. Its v2
expectation was updated, while a frozen v1 report/import check preserves legacy
reader behavior. This is a declared contract extension, not a historical repair
claim against v1.

A pre-publication boundary review found that an external direct branch did not
force fallback under the initial retained-edge model. The [before probe](cfg-evidence/external-edge-before.json)
and [frozen module](cfg-evidence/bounded-ir-before-external-barrier.js) are retained.
The current barrier drops that cross-block value. Run
`node docs/cfg-evidence/replay-external-barrier.cjs` after building the runtime for
an isolated paired replay under the current harness. This is not a claim to
reconstruct the complete pre-publication UI/runtime build.

[Qualification](cfg-qualification.json) records 152 owned concrete Unicorn paths
across x86/x86-64/ARM64 and targeted agreement/loop/guard/fallback controls. The
older 67 arithmetic specimens are a separate regression count, not extra unique
problems to add to 152. Browser checks exercise the API, touch demo, high addresses,
v1 restore, independent Python archive/hash reading and fresh disconnected
standalone analysis in Chromium and headless WebKit. Existing Phase 2/3/4 and API
suites remain regressions. Physical iPadOS Safari/Pencil and fresh native Ghidra
invocation remain **NOT_RUN**. No new architecture, loader, script console,
SharedArrayBuffer/heavy mode, file-limit increase or storage-eviction claim is made.
