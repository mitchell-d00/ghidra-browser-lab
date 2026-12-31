# Bounded IR and candidate pseudocode, first slice

This is the retained 0.7/block-local v1 account. Current 0.8 production adds the separate [CFG agreement and local-guard contract](CFG-DATAFLOW.md); its new source/schema does not retroactively change these v1 limits or qualification.

Parent: Stage 4 source `11ccadb467140828519b05bd61940f29178cec5c` (PR #6, open at
entry). This work is a separate version/stacked change, not a rewrite of retained
Phase 1–4 qualification. The existing engines, file/work bounds, source labels,
source distribution and optional real Ghidra bridge remain.

The calculator reference is [Mitchell Tech V120.2](https://github.com/mitchell-d00/Mitchell-Tech-V120.2-A-self-teaching-scientific-and-graphing-calculator-/tree/d6f6ccb4fddf11890c0b6b5aaa510157e7308ac6).
Its published parser, expression nodes, simplify/show routines and explicit worker
limits informed this design. Its original symbolic teaching rules and bundled
Nerdamer CAS are distinct. No Nerdamer engine is copied into Lab, and no C-use
variant was located in advertised calculator refs/history during inspection.
No C integration is claimed by this slice. Machine registers here use exact
BigInt bit-vector semantics, not floating-point or unrestricted real/complex CAS.

## What runs

The actual Capstone worker now also loads a source-hashed `bounded-ir.js` module.
Each candidate basic block starts with unknown incoming registers. It emits one
bounded IR row per retained instruction with exact source address/file offset,
operation, register version, width, shallow expression AST, use/definition links,
constant fact where established and an evidence explanation. Constants/addresses
are hex strings; high 64-bit values do not go through JavaScript Number.

Supported forms are intentionally narrow: 32/64-bit register/immediate MOV/MOVABS,
ARM64 ADR/ADRP, 64-bit RIP-relative LEA, and unshifted width-matching ADD/SUB/AND/OR/
XOR (ARM64 ORR/EOR). Same-register XOR/SUB zero idioms are recognized. Register
versions are **block local**, with the x86-64/ARM64 32-bit write zero-extension
rules and appropriate truncated reads. Partial-register writes, memory loads and
stores, stack effects, comparisons, SIMD, shifts and other unsupported forms are
shown as `opaque(...)` and clear all known register facts. Calls also clear facts.
NOPs retain them. This conservative loss is visible rather than guessed away.

Pseudocode shows explicit-width assignments, opaque rows, unresolved branch
conditions and conventional return-register observations linked to instructions.
It is **heuristic IR pseudocode, not original or necessarily compilable C**.
No source signature, stack variables, recovered types, flags, memory alias model,
phi/join values, cross-block SSA or general data-flow proof is claimed. A constant
fact within an already-selected block is conditional on that block/operand form;
it does not prove reachability or a function boundary. Saved older reports with
no IR explicitly request fresh recovery rather than silently acquiring new facts.

## Indirect call candidates and ranking

For a plain x86 register CALL/JMP or ARM64 BLR/BR, a known block-local register
constant may become a target candidate. No dereference, jump-table or pointer-
authentication semantics is guessed. Authenticated branch variants remain opaque
for target recovery. Only **call** candidates with a unique bounded executable
mapping, valid alignment and no known instruction-interior conflict can be queued
as additional function seeds. Branch candidates remain observations; CFG edges
are not silently repaired from them. Queueing a seed is not verification of a
callee, a signature or whole-binary completeness; limits may prevent visiting it.

The original Capstone indirect-reference gap remains on the record alongside the
IR candidate. References displays a separate IR candidate table. Evidence scores
combine seed kind, bounded incoming direct calls and string-reference candidates.
The score is an inspectable navigation aid, **not a probability, correctness
score or novelty/importance judgment**. It does not reorder or prune prior seeds.

Bounds remain 64 function candidates, 4096 instruction visits, 1024 instructions/
IR rows and 128 retained blocks per candidate. The file limit remains 8 MiB.
Blocks excluded by recovery truncation have no invented IR. Module and recovery
source hashes travel in the worker report and investigation manifest/review;
full ASTs/uses, ranking evidence and candidates travel in workspace.json. Import
validation bounds the added data; importing a report does not authenticate or
recompute its semantic claims.

## Measured qualification

`npm run test:ir` compares **67 owned arithmetic specimens** with actual pinned
Unicorn execution (x86, x86-64, ARM64). Seeded arithmetic cases are deterministic;
these are finite implementation checks, not proof of complete CPU semantics.
Targeted controls cover wraparound, aliases/zero extension, opaque operations,
call kills, lack of join propagation, high addresses, indirect seeding, memory-
based unresolved targets, authenticated-call refusal, and imported AST limits.

The public [JavaScript API](JAVASCRIPT-API.md) drives fresh analysis/pseudocode and
explicit guest execution without selector clicking. Its first cancellation-race
failure is retained beside the generation-guard fix. See
[analysis-api-qualification.json](analysis-api-qualification.json) for exact runs,
source hashes and checks not run. The original browser, Phase 2/3/4 and offline
suites remain regressions. Physical iPad Safari/Pencil testing is still NOT_RUN.

Larger-file/virtual-memory work, more architectures, loaders/hooks, type recovery,
a script console, plugins and general decompilation remain future slices. This
implementation does not gain them by appearing in the broader roadmap.
