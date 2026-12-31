# GhidraLab JavaScript API 1.3.0

Shipped in application 0.11.0, [PR #11](https://github.com/mitchell-d00/ghidra-browser-lab/pull/11). [Current workbench guide](CURRENT.md) · [publication pin](sprint-publication.json).

`window.GhidraLab` is the supported browser-local workbench API. An LLM instance
can drive it through a browser automation connection capable of executing
JavaScript in the lab's page, for example `page.evaluate`. A URL alone does not
provide that access. No API key or network service is required. This is **not an
HTTP endpoint, an authentication boundary, or a sandbox for untrusted scripts**;
same-page JavaScript already has that page's privileges. It does not execute C or supplied JavaScript. The optional restricted Python
dialect is interpreted from validated AST in a separate worker; general Python
and FFI are unsupported.

The API uses the same application state, workers and engines as the touch UI.
Load/recover/analyze/patch/guest actions update the visible workbench. It does not
implement a second analyzer. Physical iPad/Pencil qualification remains separate.

## Quick start for a browser agent

Execute in the Lab page's JavaScript context:

```js
const lab = window.GhidraLab;
await lab.ready();
lab.commands(); // synchronous capabilities and explicit command names

await lab.load({
  name: 'add-demo.bin',
  bytes: [0xb8, 7, 0, 0, 0, 0x83, 0xc0, 5, 0xc3],
  settings: {architecture: 'x86-64', base: '0x100000'}
});
await lab.analyze({pattern: 'B8 07'}); // actual Pyodide Python
const decoded = await lab.recover(); // actual Capstone + bounded Browser Lab IR
if (!decoded.ok) throw Error(decoded.error.message);
const view = await lab.pseudocode({functionIndex: 0});
console.log(view.result.text); // heuristic machine-width IR, not original C
await lab.select({offset: 0, functionIndex: 0, view: 'pseudo'});
await lab.annotate({offset: 0, kind: 'poi', text: 'Review arithmetic specimen'});

// Guest execution is a separate, explicit action, never implied by recovery.
await lab.emulate({action: 'initialize', length: 9});
const run = await lab.emulate({action: 'run', count: 20});
console.log(run.result.registers.RAX); // 0xc for these owned specimen bytes

const packet = await lab.exportInvestigation();
// packet.result.data is ZIP base64; save it outside the browser if needed.
await lab.save({name: 'Arithmetic inspection'}); // named IndexedDB snapshot
```

A Playwright agent can call one command without selectors:

```js
const reply = await page.evaluate(
  ({command, params}) => GhidraLab.request(command, params),
  {command: 'readBytes', params: {offset: 0, length: 9}}
);
```

Do not paste an original project's private bytes into an external chat merely
to use this interface. The API itself reads only explicitly supplied bytes and
this page's current workspace; it does not fetch arbitrary URLs or local paths.

## Result contract

All command methods and `request(name, params)` return Promises with independent
copies. Editing a returned report cannot edit the workbench. Results have:

```js
{ok: true, apiVersion: '1.3.0', revision: 3, result: /* command value */}
{ok: false, apiVersion: '1.3.0', revision: 3,
 error: {code: 'INVALID_ARGUMENT', message: '...'}}
```

Codes are `INVALID_ARGUMENT`, `UNKNOWN_COMMAND`, `BUSY`, and `OPERATION_FAILED`, plus `NO_REPORT`, `INVALID_CURSOR`, `STALE_CURSOR` and `RESULT_TOO_LARGE` for bounded queries.
Check `ok` on every reply. `version` is a constant string; `commands()` is the one
synchronous metadata function. `ready()` is a convenience method for `request('status')`, not an additional command name. It resolves when initial workspace restore
has settled; `result.storageAvailable` may be false, so it does not guarantee a
successful persistent save. `save()` acknowledges the actual IndexedDB transaction.

One API mutation runs at a time. A concurrent API mutation returns `BUSY`; it is
not queued to run unexpectedly later. Reads and explicit cancellation are allowed.
Touch/keyboard actions can still change bytes during an asynchronous operation;
existing byte-revision checks reject stale results. A stopped worker is not a
live guest. Restoring a trace never resumes execution. Worker startup allows 90
seconds; analysis/emulation requests retain the existing 30-second client timeout.

## Commands

All parameters are optional objects unless fields are listed as required. Methods
are also callable as `request('command', params)`.

| Command | Parameters / result |
| --- | --- |
| `status` | Lightweight file, revision, view, storage/report presence and NOT APPLIED proposal summary; source labels remain explicit |
| `missions` | Five built-in mission IDs/names/types; no solving implied |
| `load` | Required `bytes`; optional `name`, `settings`. Accepts Uint8Array, array of integer bytes, or canonical base64; copies input; 1 byte–32 MiB |
| `loadMission` | Required `id` from `missions()` |
| `readBytes` | `offset=0`, `length=min(256, remaining)`; returns hex, never an unbounded dump; maximum 4096 bytes |
| `analyze` | Optional `pattern`, `settings`; actual Pyodide report |
| `recover` | Optional `settings`; Capstone/recovery/IR report with source pins and candidate evidence |
| `report` | Required `engine`: `python`, `capstone`, `ghidra`, `unicorn`, `script`, `diff` or `script-failures`; current included report, no automatic rerun |
| `runScript` | Required restricted Python `source`; `offset=0`, `length=64` (≤65536); read-only bounded output, no general eval/exec |
| `scriptPasses` | `action`: list/save/remove; JSON templates only, no autorun |
| `structures` | `action`: list/define/bind/unbind/remove; manual definitions and file-offset bindings |
| `inspectStructure` | Required structure `name` and file `offset`; user interpretation with exact 64-bit values |
| `patchDiff` | `offset=0`, `length=32` (≤256), optional analysis `settings`; independent original/current Capstone streams, ≤64 instructions each |
| `searchConstants` | Required `value`; bounded paginated saved numeric-operand candidates |
| `guestTrace` | Bounded paginated retained guest trace, ≤20 rows per page; no execution |
| `pseudocode` | `functionIndex=0`; source label, heuristic flag, entry and text from current bounded IR |
| `select` | Required file `offset`; optional candidate `functionIndex`, `view` (`disasm`, `pseudo`, `strings`, `structure`, `symbols`, `references`, `flow`) |
| `annotate` | Required file `offset`, `text` ≤2000 characters; `kind`: `note` (default), `poi`, `breakpoint`; existing 500-annotation bound |
| `patch` | Required file `offset`, byte `value`; optional `expected` old byte. Mismatch rejects. A real patch invalidates analysis reports, proposal and guest as in UI |
| `emulate` | Explicit actions described below; no process/OS loader |
| `importGhidraReport` | Required `report` object; bounded schema and current input SHA-256 checked. Imported producer is a label, not authenticated origin |
| `stageGhidraProposal` | Required exact exported hex `address` (without `0x`), `field` (`name`, `eol`, `plate`, `poi`), and `value` (string or null). Same report/byte/value preconditions as UI; returns **NOT APPLIED** |
| `proposal` | Included proposal and NOT APPLIED state; no host mutation |
| `exportInvestigation` | Returns `{name, mime, encoding:'base64', sha256, data}` for the same bounded, hash-checked v2/v3 ZIP as UI; no download-dialog dependency |
| `importInvestigation` | Required `bytes` (same encodings), ≤128 MiB; validates/restores reports, refs, IR, layout, notes, ink and proposals; does not execute them |
| `save` | Optional project `name`; creates a named IndexedDB snapshot and returns its ID. Opening/deleting named snapshots remains in UI in v1; ZIP transfer is available through API |
| `cancel` | Stops the shared Python/Capstone/Unicorn worker; pending API operation returns an error, not a result from a replacement worker |

Analysis `settings` are `architecture` (`auto`, `x86`, `x86-64`, `arm64`), `start`
(file offset), `base` (program address), and `sliceIndex` (null or an available
universal-slice index). Use strings for high addresses, e.g.
`'0xffff800000001000'`; unsafe JavaScript numeric addresses are rejected. The
underlying analyzers enforce exact 64-bit bounds, executable mappings, alignment,
encryption refusals and explicit Mach-O slice selection. Run container Python
analysis before selecting a slice. A nonempty settings change invalidates the
previous guest; initialize explicitly afterward.

Emulation actions:

- `initialize`: optional analysis `settings`, `length` 1–65536, `loaderMode` (`fragment` or `mapped-data`), explicit `hooks` and `watches`. See [guest bounds and ABI models](THREE-STAGE-SPRINT.md#1-bounded-guest-execution-improvements).
- `step`, or `run` with `count` 1–500 (default 1). Uses current fragment breakpoints.
- `register`: `name` and string `value`, e.g. `'RAX'`, `'0x7'`.
- `memory`: string guest `address`, `length` 1–256 (default 64).
- `writeMemory`: string guest `address` and hex bytes in `hex` (≤768 characters).
- `stop`: ends current guest worker. No session tokens are returned by the API.

The actual Unicorn adapter retains its register whitelist, memory maps/protections,
10,000-instruction limit, blocked syscalls and unsupported/fault stops. Supplying
an address does not grant access to host/browser memory. Saved traces do not
create a new guest. There is no native Ghidra apply command, arbitrary script
command, generic fetch command or automatic bridge POST in API v1. Host writes
still require the separate reviewed native dry-run / explicit-apply workflow.

## Verification and compatibility

`npm run test:api` drives actual Python, Capstone/IR and Unicorn using API commands
only, with DOM reads only to assert displayed results. Repeat with
`BROWSER=webkit`. It exercises clones, navigation/notes, host-snapshot transport,
proposal-only behavior, archive round trips, non-resumed traces, patch preconditions,
concurrency, cancellation/restart, invalid inputs and a standalone page after real
HTTP server shutdown. No physical iPad, Pencil or fresh native Ghidra run is implied.

This API is first introduced after Stage 4. Older deployed builds do not expose
`GhidraLab`. Use this branch's full offline package until it is merged/deployed;
[analysis/API qualification](analysis-api-qualification.json) identifies its tested
source and retained first failure. The original internal objects remain available
for backward compatibility; only this documented API has the v1 contract.

## 0.8 analysis reports

API methods/envelopes remain version 1.0.0. Current Capstone recovery includes [CFG IR v2](CFG-DATAFLOW.md), with predecessor-agreement constants, local guards and explicit fallback/work counts under `functions[].lifted.dataflow`. Older IR v1 investigations remain saved v1 results; they are not recomputed during import. New v2 IR needs the current reader. That 0.8 report extension did not add query methods. The additive 0.9 / API 1.1 extension below adds bounded queries and local route labels. No MCP/WebSocket/WebLLM transport is implemented.


## Bounded queries and route labels (0.9 / API 1.1)

[Full query contract, cursor rules and repeatable agent task](API-QUERIES.md).
Existing 1.0 commands retain their parameters and behavior; envelopes now report
`apiVersion: '1.1.0'`. `analyze`, `recover`, `report`, `pseudocode` and archive
exports retain their prior, larger bounded output. The new small-reply guarantee
applies only to the nine query commands, not to the entire API. Do not return the
full `recover` result to a model if it needs only `getSummary` and a page of rows.

`annotate`, `patch` and `stageGhidraProposal` now record an origin for newly created
notes/POIs, actual changed bytes, and current staged edits. UI-created counterparts
record `workbench-ui`. These are **unverified entry-route labels**, not model,
human or trusted producer identities. Imported labels are saved claims. Unknown
legacy origin stays unknown. No caller-supplied `origin` parameter can override
the API route on these mutation methods. Notes and proposals remain unverified;
byte patches are actual local edits, not host writes or merely staged proposals.

Named `save()` is separate from the debounced current-workspace autosave used on
reload. Creating a named snapshot does not promise that a subsequent immediate
reload opens that snapshot. Export/import an investigation for explicit transfer;
wait for the current-workspace autosave acknowledgment when qualifying reload.


## Larger local files and bounded listing windows (0.10 / API 1.2)

[Current size, memory and rendering contract](LARGER-FILES.md). `commands()` now
reports `maxInputBytes: 33554432`, `maxInvestigationBytes: 134217728`,
`nativeBridgeMaxBytes: 8388608` and `listingWindowRows: 128`. Envelopes report API
1.2.0; the current bounds supersede the earlier API 1.1 input limits. `status`
adds `browserInspection`: scan count, byte revision and the browser's retained
string cap, for inspecting cache reuse without private state access.

`load`, offsets, the Python suite and workspace binaries support up to 32 MiB.
Investigation and base64-workspace imports cap at 128 MiB; encoded size is separate
from input-binary size. Native bridge uploads remain capped at 8 MiB, and Unicorn
fragment/work limits remain unchanged. Old readers can refuse files above their
old bound. New query page/scan limits and cursor behavior remain unchanged.

Capstone listing navigation shows 128 instructions at a time. API `select` follows
a late instruction into its window and hex page. `disassembleRange` still returns
at most 50 saved instructions and does not depend on the visible window. This is
a bounded in-memory increase, with no SharedArrayBuffer or streaming-file mode.


## API 1.3 additions

[Complete sprint method contract and bounds](THREE-STAGE-SPRINT.md). Adds
`runScript`, `scriptPasses`, `structures`, `inspectStructure`, `patchDiff`,
`searchConstants`, `guestTrace`, and file-range filtering in `getReferences`.
`emulate.initialize` adds explicit `loaderMode`, `hooks`, `watches`. `report`
accepts `script`, `diff`, `script-failures`. Existing native bridge behavior and
all existing analysis/work bounds stay in force. The release is merged and deployed; [publication identity](sprint-publication.json), the original [local receipt](sprint-qualification.json) and the subsequent [ink repair](sprint-ink-repair.json) keep their separate source pins and times.

## 0.12: indirect recovery evidence

The API remains 1.3; no transport, authority or command is added. Candidate reports can include `controlTargets` and `indirectSourceSha256`. `getReferences` can return `call-candidate` / `branch-candidate` rows with `candidateId`, `provenance`, `admission`, `decoded` and pointer address/offset/width/literal bytes. These remain static file/register candidates; runtime control flow and original CFG edges are unverified. Follow a decoded target via the candidate list or explicit `select` with its matching function index. [Contract and budgets](INDIRECT-RECOVERY.md). [PR #13](https://github.com/mitchell-d00/ghidra-browser-lab/pull/13) records release status; the live build manifest distinguishes deployed 0.12 assets from an earlier cached build.
