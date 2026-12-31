# Phase 3, first slice: inspectable analysis and reviewed host exchange

Baseline: Phase 2 merge f7ae6a42f87b4d8c2d1597e104f97573ee36df70.
This slice selects the custom, bounded analysis pipeline path. Capstone still
provides instruction decoding; Browser Lab's reference and boundary analysis is
explicitly heuristic. No new Rizin/Pyre engine or on-device decompiler is claimed.

## Reference navigation

Load **Reference map demo**, recover candidates, then search for CYPRESS in
**Analysis navigator** or inspect References. Candidate entries come from the
existing entry/start, symbol/export and direct-call seeds. A walk now stops at
another known seed rather than silently absorbing its body. A boundary stop is
recorded; it is not proof of a function boundary or a complete tail-call analysis.

The report adds incoming/outgoing calls, function summaries, cross-reference
candidates and explicit unresolved references. It recognizes direct branch/call
targets, narrow RIP-relative / absolute x86 memory operand forms, ARM64 ADR/ADRP
and literal loads, and adjacent ADRP+ADD address construction in a single candidate
block. Those data-reference forms are derived from Capstone-rendered operand text;
they are not a full operand/value-flow or alias analysis. Register/index/segment
based memory targets and indirect control flow are left unresolved. ARM64 page
addresses are distinguished from byte-level references. File-backed segment/section
maps resolve data addresses separately from the bounded executable recovery ranges.
Conflicting file mappings stay ambiguous. String links match bounded string-scan
candidates at exact file offsets; they do not establish how a string is used.

The index caps resolved and unresolved rows at 4,096 each, candidate functions at
64 and linked string candidates at 2,048. Addresses remain exact hexadecimal
strings. Search covers candidate functions, references and user annotations/points
of interest, showing at most 100 results (20 for an empty query). Follow-source
and follow-mapped-target buttons preserve file offset/program address distinctions.
Alt/Option+K focuses search. No regex or arbitrary scripting console is exposed.

## Persistent work arrangements

Candidate, Python, Unicorn, ink and host-exchange tool sections can be collapsed
with touch controls. Their states travel with named workspaces and investigation
ZIPs alongside compact/split modes, reports and annotations. Reports remain usable
while controls are collapsed. Restoring a workspace still never executes a guest
or applies a host edit.

## Host annotation exchange

The upgraded real Ghidra exporter includes up to 512 instruction-start annotation
targets, prioritizing exported function entries. Targets use unqualified hexadecimal
addresses of at most 64 bits; overlay/qualified address spaces remain viewable
in the report but are not offered for host edits. Each target contains its complete
instruction bytes (up to 32), function name when applicable, EOL/plate comments and
the NOTE bookmark in the `Browser Lab` category. Values beyond declared limits are
blocked for editing rather than used as truncated write preconditions. This is a
bounded snapshot, not a dump of every annotation in a project. Old reports remain
readable; proposals require a new export with annotation targets.

Open a byte-matching Real Ghidra report, choose a target and stage a local function
name, comment or point of interest. Proposals and host snapshots remain distinct.
Comment/POI null (or empty input) clears that field; names must be simple identifiers
of at most 100 characters. Exported proposal JSON includes original file SHA-256,
a fingerprint of the saved report, exact expected values and instruction bytes.
At most 500 edits / 1 MiB are permitted. Proposal import/export is checked against
the current report. Replacing a report can leave a visibly stale proposal that
must be discarded/restaged; it is never silently rebased.

The browser has **no host-write endpoint**. To apply a reviewed proposal:

1. Back up or copy the host Ghidra project and review the JSON.
2. Run `bridge/WebApplyAnnotations.java proposal.json receipt.json` in Ghidra
   Script Manager or headless `-postScript` for a **dry-run**.
3. Review the DRY_RUN receipt. Add `--apply` as the third script argument only
   when explicitly choosing to write to that project.
4. Inspect the APPLIED/REJECTED receipt and export a fresh WebExport report to
   bring actual host state back to the tablet. Importing the receipt alone does
   not update the tablet's host snapshot.

The native script checks the imported program's original executable SHA-256,
program language/image base, current instruction bytes and every expected value
before opening a transaction.
It rejects duplicate edits, invalid targets/names and conflicting names. One stale
precondition rejects the whole batch before writes. Writes use a Ghidra transaction;
a write exception/cancellation rolls it back. The binary SHA identifies the
original imported file; it does not certify all mutable project memory. Instruction
bytes and value checks cover the proposal's target locations. The report fingerprint
is provenance metadata, **not authorization or an independently verified signature**.
The explicit host invocation supplies the write decision. Run against a quiescent
project copy: this script does not claim a cross-writer compare-and-swap protocol
or an independent project-lock controller.

A saved proposal in IndexedDB or an investigation is labeled **not applied**.
Manifest `proposedChanges` records it separately from executed analysis passes.
File patches invalidate the byte-bound proposal; a saved report/proposal is never
an execution attestation. This is manual reviewed exchange, not automatic live sync.

## Validation and remaining scope

Actual Capstone tests cover known-seed boundaries, direct/incoming calls, RIP and
ARM64 references, high addresses, ambiguous maps and unresolved indirect targets.
The real Ghidra 12.2 check compiles both Java scripts and tests dry-run, annotation
application/readback, stale replay, mixed-batch rejection, wrong file and changed
instruction bytes on an owned C fixture. It never executes the inspected binary.
Browser, offline, persistence and exact source qualification are recorded in
phase3-qualification.json when complete.

Rizin/Pyre, arbitrary scripting, general data flow, jump tables, whole-binary
function recovery, automatic host synchronization and larger-than-8-MiB analysis
remain future work. Physical iPad testing of new controls/Pencil/offline behavior
remains NOT_RUN; earlier basic iPad loading/use was user-reported, separately.

[Return to the README](../README.md) · [Continuity and public re-entry](CONTINUITY.md) · [Validation history](VALIDATION.md)
