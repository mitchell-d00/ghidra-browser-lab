# Focused agent queries — introduced in API 1.1 / application 0.9

Current input/container bounds are extended in [application 0.10 / API 1.2](LARGER-FILES.md). The query page/scan/cursor contract below remains; its earlier 8 MiB file bound is superseded.

`window.GhidraLab` is the supported same-page API. This release is stacked on the
0.8 CFG slice, parent `f43bf678f34472969a774a9397121bf7ab64a432`. It adds read
projections and explicit local route records. Analysis algorithms, architecture
support, 8 MiB upload bound and bounded Unicorn execution are unchanged.

No MCP, WebSocket, extension listener, remote iPad control or embedded LLM is
implemented. A caller needs authorized JavaScript execution in the actual Lab
page. Same-page JavaScript is not a security boundary. Supplied binaries remain
data unless the caller explicitly initializes and steps the bounded guest.

## Repeatable focused inspection

Run this in the current Lab page or through `page.evaluate`. These owned bytes
return 12; there is no unknown third-party binary in the demonstration.

```js
const lab = window.GhidraLab;
const checked = r => { if (!r.ok) throw Error(r.error.code + ': ' + r.error.message); return r.result; };
checked(await lab.ready());
checked(await lab.load({name: 'owned-add.bin',
  bytes: [0xb8, 7, 0, 0, 0, 0x83, 0xc0, 5, 0xc3],
  settings: {architecture: 'x86-64', base: '0xffff800000001000'}}));
// Keep full analysis replies inside the page; give the agent only acknowledgments.
checked(await lab.analyze());
checked(await lab.recover());
const summary = checked(await lab.getSummary());
const functions = checked(await lab.listFunctions({limit: 10}));
const listing = checked(await lab.disassembleRange({functionIndex: 0, limit: 20}));
const graph = checked(await lab.getCandidateGraph({functionIndex: 0, limit: 8}));
checked(await lab.annotate({offset: 0, kind: 'poi', text: 'Candidate: adds 7 and 5; review locally'}));
// Separate explicit guest execution, under existing memory/instruction limits:
checked(await lab.emulate({action: 'initialize', length: 9}));
const trace = checked(await lab.emulate({action: 'run', count: 20}));
console.log(trace.registers.RAX); // 0xc for this specimen
// Return only the needed projections to the outside caller.
({summary, functions, listing, graph});
```

`npm run test:queries` runs a fuller owned probe with actual Python and Capstone:
125 matching strings, two candidate functions, exact high addresses, a wildcard
match straddling the byte-search scan pause, API/UI origin comparison, a synthetic
host-report transport, IndexedDB reload and independent ZIP/hash review. It then
uses a fresh standalone page after its HTTP server is actually stopped. Repeat
with `BROWSER=webkit`; it is still a headless browser test, not physical Safari.

## Query contract

All methods use the existing copied success/error envelopes. New query result
objects are capped at 64 KiB UTF-8, with at most 48 KiB of projected row data per
page; the implementation also enforces row caps. A large Unicode page can return
fewer than the requested `limit`. Query input keys are strict. Addresses are
0x-prefixed hexadecimal strings, never unsafe JavaScript numbers. File offsets
are nonnegative integer byte indexes; they are not virtual addresses.

| Method | Parameters and bounds | Evidence / result |
| --- | --- | --- |
| `getSummary({})` | No parameters | File identity, report presence/pins, Python header/entry metadata, first 8 section summaries, 8 highest retained entropy samples, candidate/reference counts and limits. Entropy is descriptive, not a verdict. No automatic hash or engine run; absent hash is null. |
| `searchStrings` | `query=''` ≤256 chars, `caseSensitive=false`, `encoding='any'` or ASCII/UTF-16LE/UTF-16BE, `limit` 1–100, `cursor` | **Pyodide Python** retained string candidates. Literal match over saved text, which itself may be truncated; no regex execution or fallback scan. Returned text ≤256 code units, with a projection-truncation flag. |
| `searchBytes` | Required `pattern`: 1–64 hex byte / `??` tokens, `offset=0`, exclusive `end=file size`, `limit` 1–100, `cursor` | **Browser decoder** byte-search helper over current bytes; not disassembly. At most 65,536 candidate starts checked per call. Overlapping matches retained. Range-crossing matches excluded, scan-pause-crossing matches included. |
| `listFunctions` | `limit` 1–50, `cursor` | Saved Capstone/recovery candidates: indexes, exact entries/offsets, `instructionCount`, `blockCount`, evidence and nonprobabilistic rank score. No embedded instruction list. |
| `disassembleRange` | `functionIndex=0`, file `offset=0`, `limit` 1–50, `cursor` | **Capstone WASM** saved candidate instructions whose start offset is at/after requested offset, in saved order. Does not decode arbitrary new bytes. No silent Browser decoder fallback. |
| `getCandidateGraph` | `functionIndex=0`, `limit` 1–16 blocks, `cursor` | Saved block IDs, starts/ends, file offsets, instruction counts and outgoing edges. No nested instructions or lifted IR; fetch instruction slices separately. Heuristic, incomplete edges remain explicit. |
| `getReferences` | Optional exact string `address`, `direction='either'` (`from`, `to`, `either`), `includeUnresolved=true`, `limit` 1–50, `cursor` | Saved resolved **candidates** plus unresolved rows, evidence and mapped string candidates. Exact numeric-address comparison handles zero padding/high 64-bit values. No new target proof. |
| `listAnnotations` | Literal `query=''` ≤256 chars, `limit` 1–20, `cursor` | Saved notes/POIs/breakpoints, current indexes, origin labels. Text projection ≤512 code units; full saved text remains in workspace/ZIP. |
| `patchHistory` | `limit` 1–100, `cursor` | Last 500 actual byte changes, oldest retained first, with before/after, file offset, local revision/time and origin. `olderRecordsDropped` is explicit. |

Default row limit is 20, or 16 for graphs. Paged results contain `epoch`, `items`
and `nextCursor` (null at the retained end). Array queries include `retainedTotal`
for the filtered **saved** rows. This is not a claim of complete real-program
recovery. Source caps and warnings remain visible. `searchBytes` instead reports
`range`, `scanned` and `scanComplete`; an empty hit page with `nextCursor` is not
absence from the remainder of the range. Continue until null to finish that scan.
A pattern longer than the selected range simply produces no matches.

Projection bounds shorten long textual fields. Full saved reports remain
available through the older `report`, `pseudocode` and investigation methods;
those older methods do **not** acquire the new small-query guarantee. The methods
`analyze` and `recover` still return their original full results for compatibility.

## Cursors and concurrency

Cursors belong to one page-session instance, one normalized query and one observed
evidence epoch. Changing only the requested page `limit` is allowed. Keep the
other arguments identical on continuation. Navigation alone does not change the
evidence. Loaded/patched/restored bytes, replaced reports, local note changes,
proposal changes and patch-history changes invalidate cursors. Cursors are not
portable across reloads, tabs or exports and are not authority tokens.

A changed/foreign epoch returns `STALE_CURSOR`. Bad cursor syntax or changed query
arguments return `INVALID_CURSOR`. Restart rather than combining pages from
separate epochs. Missing required analysis returns `NO_REPORT`; run/import the
named matching engine explicitly. There is no fallback to a different engine.
`RESULT_TOO_LARGE` fails closed if a projection cannot meet its limit.

Queries are reads under the existing API busy guard and can inspect the last
completed evidence during an asynchronous analysis. Completion replaces that
report and changes the epoch on the next query. This is not a transactional freeze
of the UI: touch/keyboard interaction can still change state. The existing byte
revision, cancellation and native proposal preconditions remain in force.

## Origin records, persistence and limits

New API annotations and staged Ghidra edits carry:

```json
{"origin":{"route":"javascript-api","apiVersion":"1.1.0"}}
```

UI counterparts carry `{"origin":{"route":"workbench-ui"}}`. API callers do
not choose their label through an `origin` parameter. A browser extension, human
console operator or LLM can all use the JavaScript route; it does not identify
which one did so. An imported label is not authenticated. There are no signatures,
trusted timestamps, append-only guarantees or verified-analysis promotion.
Legacy origin stays absent/null and displays “Legacy / origin not recorded.”

Byte patches remain actual edits to local workspace bytes. A failed expected-byte
check changes nothing and creates no success record. A no-op has no actual-change
record. Actual patches invalidate analysis reports, guest and host proposals as
before. UI undo creates its own reverse-byte record. New loads reset history;
restores preserve the supplied bounded history. Imported records are not replayed.
The 500-record cap drops oldest records and increments the disclosed counter; it
does not fabricate missing legacy history. Counter exhaustion refuses an edit.

Origins/history persist in IndexedDB snapshots, workspace JSON and the existing
v2 investigation ZIP's `workspace.json` and hash-checked literal `REVIEW.md`.
The manifest gives retained/dropped patch counts. Older readers may ignore these
additive fields; they cannot authenticate or reconstruct this history. Names,
comments and POIs staged for Real Ghidra remain **NOT APPLIED**, with their original
file/report/instruction-byte/expected-value checks and separate native apply path.
The native importer contract is unchanged; this release does not claim a fresh
native Ghidra qualification.

## Retained development stops

See [first driver count stop](api-query-evidence/first-driver-count-stop.log) and
[second autosave stop](api-query-evidence/second-driver-autosave-stop.log). The
first asserted absence of an `instructions` key when it held only a count; the
projection is now explicitly named `instructionCount`/`blockCount`. The second
assumed named-snapshot completion implied current autosave completion; the driver
now waits for the latter before reload. These are retained pre-publication
interface/test corrections, not alleged historical engine defects. They do not
establish failures in the earlier pinned 0.8 analyzer.


## Physical user observation

During this development the owner reported **“Pen works iPad works.”** This is
recorded as USER_REPORTED_WORKING, with the tested revision and device/software
versions unspecified. It credits real user testing and does not substitute a
headless browser result for it. This API build was still unmerged when reported;
its direct physical qualification remains pending. The [physical task worksheet](STAGE4-IPAD-CHECKLIST.md)
keeps that observation and the remaining detailed rows separately.
