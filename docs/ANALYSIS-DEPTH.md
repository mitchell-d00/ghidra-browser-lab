# Analysis depth: measured gaps and next scope

[Current guide](CURRENT.md) · [Repeatable observations](analysis-depth-audit.json) · [Probe source](../tools/audit_analysis_depth.cjs)

This inspection uses the implementation merged at
`237b59304d10e5836f27ab079770d717fbaa8fa8`. Source hashes in the receipt identify
the actual decoder/recovery and IR modules. Five owned static x86-64 specimens
plus an ARM32 refusal distinguish useful existing behavior, missing semantics and
deliberate work limits. No target program was executed. This is not a professional
usefulness score, broad binary corpus study, performance test or physical iPad test.

## Observed behavior

| Owned probe | Observed result | Meaning |
| --- | --- | --- |
| Direct call to an in-range function | Target decoded as another candidate | Existing positive control |
| Register set to a constant, then indirect call | Constant retained and target admitted as a candidate | Some indirect calls already work; a blanket claim of no indirect analysis is inaccurate |
| Register set to the same constant, then indirect jump | IR records target offset 32, but recovery does not visit it; graph remains unresolved | Concrete next gap: known branch candidates are not fed back into recovery |
| RIP-relative call through an in-file pointer | Pointer target remains unresolved and its function is not visited | Memory-indirect static call resolution is missing; guest hook resolution does not add static recovery capability |
| Direct branch to offset 300000 | Outside the 256 KiB retained range; target omitted. Explicit manual recovery at that offset succeeds | Work-window limit, not inability to decode those instructions |
| ARM32 request | Explicitly refused | Only x86, x64 and little-endian ARM64 are integrated/qualified |

The pinned native Capstone support flags report ARM, MIPS, PPC and RISC-V support
as well as x86/ARM64. That is an available library capability, not an exposed
workbench capability. Format mapping, branch groups, alignment/mode handling,
IR, emulation, saved reports and UI controls need their own integration/tests.

`truncated: false` is not a complete-CFG assertion. It can coexist with unresolved
indirect edges or destinations outside retained ranges. Read unresolved references,
regions, warnings and IR fallback reasons together. Unsupported memory operations
clear IR facts; unresolved incoming paths can force block-local fallback. These
stops preserve uncertainty rather than asserting a guessed destination.

## Which constraints to retain

Keep explicit work budgets, exact addresses, file-backed range checks, ambiguous
mapping/overlap refusals, source labels and opaque instructions. They bound cost
and prevent unsupported results from looking verified. The 32 MiB file ceiling
and the much smaller recovery window are different limits. Removing either
without measuring copies, storage and worker cost would not fix indirect flow.

Static triage, targeted instruction inspection, patch comparison, annotation,
small guest experiments and viewing real host Ghidra output are available tasks.
Automatic whole-program recovery and host-quality on-device decompilation remain
outside the current implementation. Professional usefulness depends on the task;
these finite probes do not establish a general professional-use verdict.

## Original next-slice proposal at the 0.11 baseline

The following items were proposed and NOT_RUN at this audit’s original pin. The [0.12 candidate](INDIRECT-RECOVERY.md) implements a separate-range form of the first two items; it does not splice candidate edges into proven CFG agreement. Follow-up ranges, broader patterns and architectures retain their own unimplemented status.

1. Feed uniquely mapped, instruction-aligned register-held branch candidates into
   bounded recovery without promoting them to proven edges. Preserve the reason,
   input pin and candidate status. Recompute/fallback when newly discovered edges
   change predecessor agreement; do not let a constant justify its own incoming
   path. Test tail-call ambiguity, conflicting predecessors, stale constants,
   instruction-interior targets, cycles and budget exhaustion.
2. Resolve an explicitly supported subset of file-backed pointer calls as static
   candidates. Pin pointer location, width, endian, source bytes and unique
   executable destination. Missing relocations, writable pointers and runtime
   imports remain uncertainty; this is not full IAT/PLT/dynamic-linker resolution.
3. Make unvisited targets actionable through explicit bounded follow-up ranges.
   Retain previous range/results and per-pass budget/coverage rather than claiming
   that a larger file or a false truncation flag means whole-file recovery.
4. Add architectures in separately qualified tiers: decode-only first, then
   control-flow/recovery and optional IR/guest support. Publish the support matrix
   instead of assuming all tiers exist because the decoder library has a backend.

Jump-table patterns, exception/unwind metadata, richer memory/data flow and source
decompilation need additional designs and specimens. None becomes shipped by
appearing here. This audit changes documentation and retains probes; it does not
expand analysis semantics or relax existing bounds.

## Reproduce

Build the pinned runtime first, then run from the repository root:

```sh
node tools/audit_analysis_depth.cjs > analysis-depth-observation.json
```

The script asserts this snapshot's two controls and three gaps, records owned
fixture bytes/hashes and queries native library support flags. If future code
changes a gap, retain this observation and issue a new audit revision rather
than treating the snapshot assertions as a reason to keep the limitation.
