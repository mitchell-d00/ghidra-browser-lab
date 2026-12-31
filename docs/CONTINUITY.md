# Artifact-carried continuity

- Identity: `browser-lab/continuity-boundary/v1`.
- Scope: the maintainer's MPLPB continuity claim and how to re-enter this lab's public records.
- Status: design claim and navigation guidance; **not a fresh-agent test result**.
- Parent: Phase 2 baseline commit `f7ae6a42f87b4d8c2d1597e104f97573ee36df70`.
- Depth: 1 relative to that explicit local baseline anchor; this is not a phase number.
- Revision/timestamp: the Git commit history of this file; later edits are different versions.
- Content SHA-256: the `docs/CONTINUITY.md` entry in the distributed source ZIP's `SOURCE_MANIFEST.json`; the manifest does not include a recursive self-hash.

## The claim being made

MPLPB continuity means that a research program can be engineered as a public
semantic substrate. A stateless AI or human, using public search and browsing,
should be able to reconstruct its structure, history, current constrained state
and revision discipline without prior private sessions or model memory.
**The artifacts carry continuity. The claim is not that an AI remembers.**

The maintainer supplied this definition:

> Multi-Platform Linked Public Building for Stateless AI Continuity is the deliberate construction of a publicly recoverable, semantically stable, constraint-bearing research architecture—composed of complete artifacts, bidirectional navigation loops, timestamped revision history, and explicit guardrails—whose purpose is to enable stateless AI systems with web access to reconstruct and continue the work from any internet-connected interface while preserving continuous vulnerability to revision and empirical test.

Its four required elements are self-describing complete artifacts (identity,
scope, status, hash, parent and depth), bidirectional navigation loops, timestamped
revision history with explicit supersession/retirement/lineage, and explicit
eligibility rules, conflict halts, absence statements and scope boundaries.

Success requires a fresh search/browse-only reader to recover stable terminology
and operator meanings across formats/models, documented failures and retracted
claims, and the distinction between operational constraints, heuristics, metaphor
and physics. This does not assert final truth of the content: it asserts that the
current constrained state is recoverable and remains revisable/testable. A
specified fresh-reader reconstruction attempt can succeed or fail; the existence
of pages or agreement in an existing chat is not that test.

Combined MPLPB is described as the local executable counterpart: a closed ledger
of self-describing pages whose reader answers only from current eligible records,
halts on conflict and states absence when no record owns a question. Continuity
is re-entry from pinned files, not accumulated private chat context.

## Re-enter this lab without the conversation

Start at the [current workbench guide](CURRENT.md) and [repository README](../README.md). The [0.11 publication record](sprint-publication.json) identifies the merged implementation, CI and deployed build; the [sprint guide](THREE-STAGE-SPRINT.md) links current bounds to retained failures and repairs. For earlier lineage, follow the
[validation history](VALIDATION.md), [Phase 2 bounds](PHASE2.md),
[Phase 2 pinned qualification](phase2-qualification.json),
[actual Phase 2 public deployment check](phase2-deployment.json),
[Phase 3 first-slice guide](PHASE3.md) and
[Phase 3 source-pinned qualification](phase3-qualification.json).
The README and guides link back here. Git history and the PRs preserve the change
boundary: [Phase 2 PR #4](https://github.com/mitchell-d00/ghidra-browser-lab/pull/4)
merged at the baseline above;
[Phase 3 PR #5](https://github.com/mitchell-d00/ghidra-browser-lab/pull/5)
is the proposed first slice when this note was recorded. Check the PR/current Git
revision for later status rather than treating this historical sentence as a live
status service. The linked source hashes qualify their recorded source versions;
subsequent edits do not silently inherit the same qualification.

Keep these layers distinct:

- Browser/Python static inspection, actual Capstone decoding, heuristic candidate
  and reference recovery, explicit Unicorn guest execution, and real host Ghidra
  output each have separate source labels and limits.
- A saved/imported report is not a new execution or producer-authentication proof.
- A host-edit proposal is not applied state or authority to write. The native
  script's checks and explicit host invocation have their own bounded contract.
- Missing evidence stays absent/NOT_RUN. Conflicting source versions require
  resolving version identity or reporting the conflict, not blending them.

These are reading instructions and documented implementation boundaries. The lab
does **not** thereby become the Combined MPLPB ledger or claim that every lab page
implements its eligibility/conflict reader semantics. CI, source hashes and the
Ghidra round-trip demonstrate their stated executable checks. A fresh agent
recovering the complete lab constraints from public search alone is a separate
continuity experiment and remains **NOT_RUN** here.
