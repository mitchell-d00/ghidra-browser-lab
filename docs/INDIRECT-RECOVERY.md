# Bounded indirect recovery — 0.12

Parent: `48ed6b405435980a446b6226c9921f2143ad2a3c` (published 0.11).
Release source: `951ba66dfc5ab457c72e61271497677a2cd026c1`.
[PR #13](https://github.com/mitchell-d00/ghidra-browser-lab/pull/13) records publication and CI;
the live build manifest records deployment. Physical-device qualification of this
revision remains separate. API commands remain 1.3.
[Current guide](CURRENT.md) · [0.11 depth audit](ANALYSIS-DEPTH.md) · [Original local qualification](indirect-recovery-qualification.json)

The local receipt intentionally retains `QUALIFIED_LOCALLY_NOT_PUBLISHED` and its
original publication flags. Those describe the measurement when it was recorded;
merging or deploying later does not rewrite that earlier receipt.

## What changes

The analyzer can follow a supported register-held constant indirect jump by
adding a **separate candidate range**. The candidate list is a navigation aid;
this does not identify a proven function boundary or decide whether the jump
is a tail call. A previously retained instruction can be referenced without
inventing a second boundary. Each new range starts with unknown registers.

The original Capstone instruction still has a null direct target. Its CFG edge
stays unresolved, and the existing IR fallback rules remain in force. No
discovered edge is fed into predecessor agreement to justify its own constant.
Memory loads, unsupported instructions, partial-register effects and conflicting
predecessors do not acquire guessed constant targets.

Static pointer-call candidates cover only x86 `call dword ptr [absolute]` and
x64 `call qword ptr [rip +/- displacement]` or `[absolute]`. The complete 4/8-byte
slot must have a unique file mapping and consistent read-only permission evidence
from supported PE sections, ELF allocated sections/PT_LOAD segments or Mach-O
segments. All overlapping slot mappings must agree. Manual/raw mappings do not
qualify pointer calls. Indexed/register/segment-relative forms remain unresolved.

The stored little-endian value is interpreted as an **image-address candidate**.
No relocation, import binding, runtime write or loader is simulated. Writable
slots, incomplete spans, contradictory mappings, destinations outside retained
executable ranges, ARM64 misalignment and known instruction-interior targets are
refused. ARM64 register-constant jumps are supported; ARM64 memory-pointer call
patterns and additional architectures are not added by this slice.

## Bounds and result labels

The existing 256 KiB recovery range budget, 64 seeds, 4,096 total instruction
visits, 1,024 instructions and 128 blocks per candidate remain. New ranges consume
those same budgets. The target pass retains at most 256 records, performs at most
128 pointer reads and reads at most 1,024 pointer bytes. Repeated calls consume
repeated read budget. Records omitted at the cap are counted, not silently
admitted. A seed can be admitted but never visited if a later work budget stops
recovery; `decoded` records actual retained target instructions separately.

`report.controlTargets` uses `browser-lab-indirect-targets-v1`. Each record pins
its source function/instruction, candidate address and file offset, provenance,
admission/refusal reason and decoded status. Qualified pointer records also retain
the slot address/file offset, width, literal bytes and mapping basis. The worker
hash-checks the shared `indirect-targets.js` implementation and returns its
`indirectSourceSha256` alongside the recovery/IR source pins.

References use `call-candidate` or `branch-candidate`, retaining the unresolved
runtime-control-flow record. They are not counted as direct calls. The References
view shows admissions and refusals; **Open candidate range** navigates to decoded
candidates. `getReferences` exposes bounded pointer/provenance fields through the
existing paginated API. The ordinary `report` command includes the full bounded
candidate report. No new host-write path or guest execution is involved.

## Retained hardening defects and repairs

Two owned contrast fixtures exposed additional defects during the sprint. A
same-file/multiple-address alias could admit a target whose recovered range used
a different virtual address. Target admission now requires the selected program
address to round-trip through the chosen file offset. A separate cache-ordering
defect could retain a rejected overlapping instruction and reuse it for a later
candidate. Rejection is now recorded in the cache before any reuse.

`tools/replay_indirect_hardening.cjs` loads the retained before helper/recovery pair
in isolated globals, runs the same owned bytes through current code, and asserts
both contrasts. The before sources remain under `indirect-recovery-evidence/before-hardening/`.
This is separate from the 0.11 missing-capability baseline. A new navigation check
also follows a retained instruction inside an existing range rather than assuming
every target begins a new function candidate.

## Evidence travels with the investigation

Rich reports use investigation v3. The workspace retains the complete extension;
the readable review includes it, and the manifest retains its module source pin.
Current import validation checks record/work bounds, instruction bindings,
pointer-value/byte consistency and pointer bytes against the workspace input.
These are consistency checks, not producer authentication. Import never runs
recovery, follows a target or resumes a guest. Earlier report schemas remain
readable; use the current reader to validate the new extension.

The baseline decoder/recovery and IR source are retained under
`indirect-recovery-evidence/`. The original depth audit remains a 0.11 observation;
its replay tool uses those frozen modules. A separate same-input replay compares
that baseline with the current implementation and retains unqualified raw-pointer
cases beside the two improvements.

```sh
# Build the pinned runtime/distribution first, as in CURRENT.md.
npm run test:indirect
node tools/replay_indirect_recovery.cjs
node tools/audit_analysis_depth.cjs
npm run test:indirect-browser
BROWSER=webkit npm run test:indirect-browser
```

The owner's earlier “Pen works iPad works” report remains credited with an
unspecified tested revision. Direct physical iPad/Pencil qualification of this
candidate and fresh native Ghidra invocation remain NOT_RUN. Jump tables, general
memory/data flow, relocations/dynamic binding, whole-program recovery and full
source decompilation remain outside this increment.

Qualification: 35 actual Capstone analyses plus separate same-input capability and hardening replays; eight native/unit command groups; all ten suites in Chromium and headless WebKit; final same-page cursor controls rerun separately. The [owned investigation](indirect-recovery-evidence/qualified-investigation.zip) is an example, not a new engine execution on import. Intermediate driver stops are classified in the receipt. File-URL navigation was blocked by the test environment; the supported HTTP-first disconnected path passed.
