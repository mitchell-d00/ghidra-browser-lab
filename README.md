# Ghidra Browser Lab

**Release: 0.12.0 · JavaScript API 1.3.0.** [Bounded indirect-recovery contract and evidence](docs/INDIRECT-RECOVERY.md) · [release PR #13 and checks](https://github.com/mitchell-d00/ghidra-browser-lab/pull/13). The live build manifest identifies the deployed executable; the PR records merge status. Start with the [current workbench guide](docs/CURRENT.md) for capabilities, use, maintenance and evidence. The versioned phase sections below preserve the development history.

[Open the workbench](https://mitchell-d00.github.io/ghidra-browser-lab/) · [Full offline ZIP](https://mitchell-d00.github.io/ghidra-browser-lab/Ghidra_Browser_Lab_Offline.zip) · [Standalone HTML](https://mitchell-d00.github.io/ghidra-browser-lab/Ghidra_Browser_Lab.html)

A touch-friendly static binary-inspection workbench with real Python in the browser and an optional installed-Ghidra connection. Open the site in iPad Safari, choose a file, and press **Run Python analysis**. No Python installation, account, server, or CDN is required for this everyday path. Static inspection does not execute instructions. The separate, explicit Unicorn controls run bounded guest fragments in isolated synthetic memory.

## Three capability levels

| Tier | Result label | Execution | Available tools |
| --- | --- | --- | --- |
| 1 | **Browser decoder** | JavaScript on the device | Hex editor, limited x86 decoder, heuristic pseudocode, ASCII strings, patches and export; original four challenges |
| 2 | **Pyodide Python** | Pinned CPython/WebAssembly in a Web Worker | PE, ELF and thin/universal Mach-O structures, mapped entries, symbols, PE imports/exports, ASCII/UTF-16 candidates, entropy, byte patterns, JSON reports and read-only restricted Python passes in a separate worker |
| 2 | **Capstone WASM** | Native Capstone decoder in that same worker | x86, x86-64 and little-endian ARM64 decoding; separately labeled, bounded Browser Lab function candidates, direct-call references and basic-block graphs; bounded CFG-agreed bit-vector IR, local branch guards, candidate pseudocode and register-held call candidates |
| 2 | **Unicorn WASM** | Real Unicorn in that same worker, explicitly initialized | Bounded x86/x64/ARM64 guest stepping, registers, stack/scratch memory, breakpoints, register/watched-memory deltas, explicit PE/ELF data maps and modeled hooks; no OS or full process loader |
| 3 | **Real Ghidra** | Optional localhost connection to installed Java Ghidra | Genuine host-side decompilation, instruction listings, signatures/variables, callers/callees, references, basic blocks, symbols and memory regions; bounded annotation snapshots plus reviewed native-script proposal application |

The middle tier has separately labeled engines with separate source labels. Capstone is an instruction decoder, not a decompiler or a complete function-recovery system. The Browser Lab recovery pass keeps indirect/out-of-window gaps explicit; separate bounded passes can queue supported register-held call/jump constants and read-only x86/x64 image pointer calls as candidates, with evidence and refusals retained. Original indirect CFG edges stay unresolved. Engine selection is visible in the instruction-listing selector; the original decoder remains available.

The Python worker runs **the same `lab_analysis.py` implementation used by the CLI**. It is not a JavaScript imitation of Python or a port of Ghidra. Python and Ghidra results occupy separate labeled sections. A Python startup failure stays visible; it never becomes a claimed Ghidra result. Saved/imported reports say **not rerun**.

## iPad and offline use

1. Open the HTTPS workbench and choose **Unicode Trail** to try the new Python mission. Run Python, find the UTF-16 marker, then verify the answer. The original Vault, Signal Gate, Branch Flip and Hidden Marker missions remain available without Python.
2. Use **Open file** with the iPad file picker. Local inspection supports files up to 32 MiB; the optional native bridge is capped at 8 MiB. Run Python, optionally with a byte pattern such as `48 ?? C3`. `??` matches one byte; this is not a regular-expression console.
3. Annotate locations as file offsets or program addresses. The hex editor always uses **file offsets**; program virtual addresses in reports are separate.
4. Wait for **Offline app cache ready** before disconnecting. The static deployment caches its local Python runtime and app files. First-time Python startup takes longer than later runs. Stop terminates the worker; the next run starts a new one.
5. Export a workspace backup. IndexedDB stores the current bytes, original bytes, annotations, analyses, view and journal; named snapshots keep separate investigations. Storage belongs to this browser profile and origin. Browser eviction, clearing site data, or private browsing can remove it; there is no cloud sync.

The full offline ZIP includes `Ghidra_Browser_Lab.html`, README, notices and `Ghidra_Browser_Lab_Source.zip` with application and corresponding Unicorn sources. [Source ZIP](https://mitchell-d00.github.io/ghidra-browser-lab/Ghidra_Browser_Lab_Source.zip). The HTML embeds the Python runtime, application code and runtime license notices; it needs no sibling runtime files. Local `file://` loading depends on the browser/file viewer's WebAssembly, Worker and storage policies. **For iPad, HTTPS followed by the offline-ready indicator is the supported starting path.** Files/Quick Look is not a full Safari execution environment. A lightweight HTML without Python is also generated explicitly; it never silently substitutes for the full edition.

An imported report's SHA-256 must match the loaded bytes. This prevents accidental file/report mismatch; it does **not** authenticate who produced an imported report. Saving a report is not a new analysis run.

## Candidate functions, graph and tablet workflow

Choose **ARM64 branch demo**, then **Recover functions**. Auto mode derives an architecture and file-backed executable ranges from Python-parsed headers. For raw bytes, explicitly select x86, x86-64 or ARM64. Optional start file offset and program address fields accept decimal or hex; the latter is the virtual address **at that start offset**. A manual range is labeled separately from a header-derived entry point.

Candidate seeds come from the chosen start/entry, compatible symbol/export records, and resolved direct calls. The graph opens when a candidate is selected. Tap a block to select its file offset, update the linked block listing and annotation location, and retain a selection entry in the journal. The full listing centers that instruction when opened. Graph pan, pinch and zoom remain available with a selected block. Taken branches are teal, fallthrough edges amber, and unresolved destinations stay explicit. Real Ghidra graphs use its exported block/destination data with their own label; the viewer does not infer a file offset for an unmapped Ghidra program address.

The sticky toolbar jumps among Graph, Listing, Hex, Notes and Tools, offers Fit graph and previous/next candidates, and displays the current input mode. **Compact work mode** moves working panels above analysis controls. **Side-by-side** places the primary view next to hex on wide windows; portrait retains the same controls in a vertical layout. Point-of-interest markers highlight matching file offsets in hex, listings and candidate blocks. They are static bookmarks, not live breakpoints.

Select Pen, Arrow or Circle/ellipse to draw on a hex or instruction row. Each vector mark stores the source, row's file offset or program address, normalized row-relative points and pointer pressure—not a screenshot or absolute screen coordinates. Hex marks follow their byte-row geometry across scrolling/resizing; listing marks are specific to their decoder source. Switch to Navigate, Finish drawing or Esc to scroll normally. Hide ink temporarily changes visibility without dropping marks. Undo removes the last mark; saved snapshots retain earlier copies.

The drawing path handles Pointer Events and coalesced samples where available. **The owner reports “Pen works iPad works” (USER_REPORTED_WORKING; exact build, device and task sequence unspecified).** Direct physical qualification of the current release and detailed pressure/palm/storage tasks remain pending in the [worksheet](docs/STAGE4-IPAD-CHECKLIST.md). This credits the physical report without inferring that every worksheet task passed. Synthetic pen events and headless WebKit verify the input/data path, not physical stylus smoothness, palm rejection or OS file handling. Marks are capped at 300 strokes / 20,000 points, with at most 1,024 points per stroke.

Keyboard shortcuts (outside text controls): Alt/Option+D recover, +G graph, +N note, +M point of interest, +P toggle pen, +F fit graph; `[` / `]` previous/next candidate; Esc Navigate. The toolbar's Shortcuts button opens the same cheat sheet. High program addresses remain hex strings / BigInt through analysis and have a selectable, non-truncated address column in the listing.

## Portable investigations

**Export investigation ZIP** is separate from the application’s offline download. It includes `current.bin`, `original.bin`, `workspace.json` (project name, notes, vector marks, reports and view settings), `REVIEW.md` (readable candidates, layout/ink inventory and NOT APPLIED proposals), and `manifest.json`. The manifest records file sizes/SHA-256, selected architecture, report engines, available source/version pins and which analysis reports are included. Export does not rerun an analysis or attest that an imported report was truly executed by its claimed producer.

Use Import workspace to open either the ZIP or the earlier base64 JSON format. Investigations containing the new script/type/diff/guest-extension objects use v3; ordinary investigations can remain v2. This reader accepts v1/v2/v3, while older readers can reject newer formats. V3 retains the same five fixed members, permits a 16 KiB manifest and up to six analysis reports; v1/v2 keep their original bounds. This tool reads only its bounded, uncompressed investigation format: fixed paths, no duplicate entries, verified ZIP records/CRC and manifest SHA-256, at most 128 MiB (32 MiB per binary entry). It rejects a stale report against different bytes. This is integrity checking, not signing or origin authentication. Original and current binaries remain separate, so patch comparisons and annotations survive transfer.

## Optional native Ghidra

Install an official [Ghidra release](https://github.com/NationalSecurityAgency/ghidra/releases) and the JDK required by that release. The exporter has been exercised against **Ghidra 12.2 with JDK 25**. Ghidra binaries are not bundled.

```sh
python3 launch.py --ghidra-home /absolute/path/to/ghidra
```

Open `http://127.0.0.1:8767/` **on that machine**, load an ELF, PE or Mach-O file, and choose **Analyze with Real Ghidra**. A function selector drives decompilation, References and Basic blocks. The bridge imports bytes into a disposable project and runs `bridge/WebExport.java` after normal headless analysis. It never launches the inspected program.

The bridge binds to `127.0.0.1` and rejects cross-origin API requests. It is not an internet backend. **An iPad cannot reach another computer's localhost.** To use deeper native results on the iPad, export the Ghidra JSON report on the host, transfer it and the identical binary, then choose **Open Ghidra report** on the iPad. This displays a saved report; it does not run Java Ghidra on the tablet.

For browser + Python on a local host, build `python-runtime.bundle.js` as below, or serve the built `site/` directory. The original launchers still work for the browser decoder without that optional build. If the full standalone HTML is served through `launch.py`, its embedded Python also works.

## Build and run

Python 3.12+ and Node 24 are used for development. The Python analysis module itself uses only the standard library.

```sh
python3 tools/build_python_runtime.py
python3 tools/build_standalone.py
python3 tools/build_distribution.py
```

The first build also fetches and verifies pinned Unicorn 2.1.4 binary/source archives. The first build downloads **Pyodide 314.0.7** and **@alexaltea/capstone-js 5.0.9**, verifies their pinned archive SHA-256 values, and bundles its CPython 3.14.2 runtime, standard library, worker and shared analysis module. No `micropip`, remote packages or arbitrary Python console are enabled. Later builds can use `--core-archive PATH` and `--capstone-archive PATH` with those same pinned archives. The bundle records per-file hashes and verifies Python runtime/source assets and Capstone JS/WASM before use. Capstone is instantiated only when requested. Input buffers cross the worker boundary as transferables; decoder/scratch allocations are released after a recovery pass. No Python proxies cross the UI boundary.

- `dist/python-runtime.bundle.js`: generated local bundle; ignored in Git.
- `Ghidra_Browser_Lab.html`: committed full, self-contained artifact.
- `site/`: deployable static directory, build-specific offline handshake/progress, full and lightweight HTML, offline ZIP, notices and `build-manifest.json` with hashes. The standalone HTML is about 27 MB and the offline ZIP about 16 MB; evidence and source additions can change archive size. Runtime serialization and ZIP metadata are deterministic.
- `python3 tools/build_standalone.py --lightweight`: explicit browser-only edition.
- `python3 tools/build_standalone.py --check`: rejects a stale committed full HTML.
- For the source localhost launcher: use `--output python-runtime.bundle.js` when building the runtime. This generated file is ignored in Git.

The Pages workflow builds this complete distribution and deploys **only `site/`**. GitHub Pages does not host Python or Java processes; client-side Python runs in the visitor's browser.

The same Python suite runs directly:

```sh
python3 lab_analysis.py sample.elf --pattern "90 ?? C3" --output report.json
```

The CLI refuses to overwrite an existing output file. UI reports and full workspaces can also be exported as JSON.

## Limits and verification

The parsers are bounded inspection helpers, not complete loaders. Mach-O universal slice selection and x86-64/ARM64 LC_UNIXTHREAD entry decoding are supported. ELF extended numbering and dynamic-linker resolution are not implemented; dyld binding/export tries, chained fixups and signature verification are not implemented. Symbol and import tables may be absent or stripped. UTF-16 scanning currently recognizes printable ASCII-range characters encoded as UTF-16; overlapping candidates are possible. Entropy describes byte distribution and establishes neither encryption nor maliciousness. The original Python/browser toy decoders leave unsupported bytes as `db`. Capstone supplies real instruction decoding, but recovery is partial: jump tables, indirect calls, exception edges, stripped boundaries and architecture-specific loader behavior are not fully reconstructed. ARM/Thumb, big-endian ARM64 and other Capstone architectures are not exposed or qualified in this slice. Real Unicorn supplies explicitly bounded fragment emulation. The bounded CFG IR/pseudocode is limited to supported register forms and local equality guards; general symbolic execution, full SSA/type recovery and on-device source decompilation are not implemented.

Reports cap tables at 512 rows and patterns at 512 hits. Capstone recovery caps executable ranges at 256 KiB around the entry/requested start, 64 candidates, 4,096 total instruction visits, 1,024 instructions and 128 blocks per candidate. The local file bound is 32 MiB; the native bridge remains 8 MiB. Capstone work limits stay fixed, so this is not whole-binary recovery. Physical-device capacity at the new limit remains unqualified. The Ghidra export caps 50 functions, 120 instructions/function, 256 references/blocks/call links/variables per function and 512 symbols/memory regions. It reports truncation. Decompilation has a five-second per-function budget; the overall bridge invocation is bounded at 360 seconds. The UI rejects delayed reports after the loaded bytes change.

```sh
npm ci
npm test
# After building the pinned bundle:
npm run test:disassembly
npm run test:emulation
npm run test:ir
npm run test:cfg
npm run test:guest-sprint
npx playwright install --with-deps chromium webkit
# Build the runtime/distribution first:
npm run test:browser
BROWSER=webkit npm run test:browser
npm run test:api
BROWSER=webkit npm run test:api
npm run test:sprint
BROWSER=webkit npm run test:sprint
# Optional, actual native installation (also requires gcc for the owned fixture):
GHIDRA_HOME=/path/to/ghidra python3 tests/native_ghidra_smoke.py
```

Browser checks use actual Pyodide, compare its report against native Python, restore IndexedDB annotations, check stale-result rejection and patch invalidation, and exercise offline and self-contained HTML operation at a touch viewport. Native qualification compiles the repository's own C fixture **without executing it**, then checks the actual Java exporter and Ghidra decompiler. Mocked bridge failure controls are separate from that real native check. See [validation record](docs/VALIDATION.md) for observed coverage and limits. Headless WebKit is useful coverage; it is not a physical iPad Safari certification.

## License and provenance

Original Lab source: MIT. Emulator-enabled combined distributions are subject to GPL version 2; the original MIT notices remain. See [distribution terms and source instructions](DISTRIBUTION-LICENSE.md). Pyodide: MPL-2.0; CPython and its bundled standard library retain their included notices under [`browser/licenses/`](browser/licenses/). These notices are also embedded in the full HTML. The runtime core is pinned to SHA-256 `2abdcc2e35208af406e07724cffa85bc582ced97e9028383ecf5462541393f95` from the [official release](https://github.com/pyodide/pyodide/releases/tag/314.0.7). Runtime notices originate from the Pyodide license and CPython 3.14.2 license; they do not relicense third-party components.

Ghidra is an NSA project released under Apache-2.0. This independent front end is not an official Ghidra/NSA product. Its optional connector uses an independently installed Ghidra. Do not expose the local development bridge to the internet; inspect hostile files only in a suitable disposable environment.

### Capstone pin and adapter

The prebuilt package is pinned to SHA-256 `7fea57d3771377fbddb7c91110c45329c8b646c063b00a2684972392f9429313` from [npm 5.0.9](https://www.npmjs.com/package/@alexaltea/capstone-js/v/5.0.9). Its wrapper source pin is [`52da0b9`](https://github.com/AlexAltea/capstone.js/tree/52da0b9c931a9f40255461250310cc96cb45c945), whose Capstone submodule is [`0225758`](https://github.com/aquynh/capstone/tree/022575848782a4801fd150fdbc927effcbca0864). This pins the shipped binary package; it is not a claim that this project reproducibly compiled Capstone from C source. BSD license/credits for Capstone and the JS wrapper are retained under `browser/licenses/` and embedded in the full HTML.

`GhidraPython.disassemble(bytes, filename, {architecture, start, base}, progress)` is the lower-level engine client. Use the supported [GhidraLab automation API](docs/JAVASCRIPT-API.md) to drive shared application state, analysis, navigation, notes, bounded guests and archives. `capstone-analysis.js` isolates native details; its decoder adapter supplies next-instruction, bounded range and generic control-group queries. The qualified adapter uses Capstone’s native group APIs instead of the package’s inconsistent JavaScript architecture-detail reader. The C API v5 instruction prefix is pinned and tested on owned x86/x64/ARM64 fixtures, including high addresses, loops, conditional branches, indirect destinations, invalid ranges and work bounds.

### Later phases

Streaming/chunked inputs, an unrestricted scripting console, Rizin/Pyre integration and automatic live host synchronization remain unimplemented roadmap items. Bounded 32 MiB inputs and the restricted Python dialect are available now. Reviewed native-script name/comment/POI exchange is available in the first Phase 3 slice. They do not become current capabilities by appearing in this roadmap.

## Phase 2 workflow

See [Phase 2 controls, bounds, Mach-O support and retained fixes](docs/PHASE2.md). Load the arithmetic demo, initialize the guest, then step or run bounded. Registers and guest memory are editable; selected-byte breakpoints affect only explicit Unicorn execution. Saved traces never resume. For universal Mach-O, run Python to list slices, select one explicitly and rerun the desired pass. [Phase 2 qualification](docs/phase2-qualification.json) records executed checks separately from physical-device gaps.

## Phase 3: reference analysis and reviewed annotation exchange

[Phase 3 guide](docs/PHASE3.md) · [qualification](docs/phase3-qualification.json)

Load **Reference map demo**, recover candidates and search for CYPRESS. The custom
bounded index adds incoming calls, data/string-reference candidates and explicit
unresolved targets. Known candidate entries bound traversal. These are separately
labeled heuristics over Capstone, not full data-flow analysis or decompilation.
**Analysis navigator** searches functions, references and user notes; Alt/Option+K
focuses it. Tool sections can collapse, and their arrangement travels with saved
workspaces and investigations.

A new real Ghidra export supplies instruction-start annotation snapshots. Stage
function names, EOL/plate comments and Browser Lab points of interest locally,
then export a **not applied** proposal. There is no browser host-write endpoint.
The supplied `bridge/WebApplyAnnotations.java` defaults to dry-run; an explicit
`--apply` script argument writes only after matching the original executable hash,
current instruction bytes and every expected field value. Re-export the host
report to see actual resulting state. The proposal/report fingerprint is provenance,
not authorization. See the guide for bounds, transactional behavior and rejection
controls. The original MIT notices and emulator-enabled GPL distribution terms
remain in effect.

Optional real-host tests (the target binary is never executed):

```sh
GHIDRA_HOME=/path/to/ghidra python3 tests/native_exchange_smoke.py
GHIDRA_HOME=/path/to/ghidra python3 tests/native_proposal_replay.py \
  --binary test-results/native-exchange/fixture.elf \
  --proposal test-results/chromium-phase3/browser-proposal.json
```

The second check requires a browser proposal produced with the retained native
fixture; normal CI labels its synthetic transport fixture separately. Native
Ghidra qualification is opt-in and is not replaced by that transport fixture.

### Pages deployment configuration

The existing workflow deploys generated `site/` assets, including the runtime and
ZIPs. Prefer **GitHub Pages → Source → GitHub Actions**. Root-branch/legacy Pages
can race the artifact deployment and serve source-tree HTML without generated
runtime/ZIP files. The Phase 2 release check observed that race; a later explicit
`pages.yml` run restored and hash-verified all downloads. The connected integration
could not change the repository Pages setting (HTTP 403). If legacy publishing
remains enabled, verify the live build manifest after releases and rerun the
artifact workflow after the legacy build completes. A successful workflow alone
is not proof that the public download URLs currently match it.

## Continuity and public re-entry

[Artifact-carried continuity and re-entry](docs/CONTINUITY.md) records the maintainer’s MPLPB definition, the public navigation path, and the distinction between executable qualification and a fresh search-only reconstruction test. The latter remains NOT_RUN for this lab; neither private chat memory nor CI success substitutes for it.

## Stage 4: portable reference review

[Controls and limits](docs/STAGE4.md) · [synthetic qualification](docs/stage4-qualification.json) · [physical iPad/Pencil worksheet: NOT_RUN](docs/STAGE4-IPAD-CHECKLIST.md)

Reference search results now offer a one-tap local candidate note and, with an exact matching host instruction snapshot, a staged EOL comment marked NOT APPLIED. The investigation v2 ZIP includes a hash-checked readable review as well as complete references, layout, ink and proposal pins. `npm run test:stage4` runs three synthetic tablet/reviewer/archive tasks; repeat with `BROWSER=webkit`. These checks do not qualify physical Apple Pencil or iPad Safari.

## Browser automation and bounded IR (0.7.0)

[JavaScript API (current 1.1)](docs/JAVASCRIPT-API.md) · [IR/operand scope](docs/BOUNDED-IR.md) · [qualification and first failure](docs/analysis-api-qualification.json)

An LLM with page-JavaScript access can call `await GhidraLab.ready()`, inspect `GhidraLab.commands()`, load supplied bytes and use the same workers as the UI. Results use copied, versioned success/error envelopes. Host annotations remain proposals; the API has no host-apply or arbitrary-script command. Candidate pseudocode now displays width-bounded expression ASTs and constant facts with source links, opaque operations and explicit block boundaries. General decompilation, loaders, new architectures and larger-file support remain future work.

## CFG agreement and local branch guards (0.8.0)

[Guide and bounds](docs/CFG-DATAFLOW.md) · [qualification](docs/cfg-qualification.json)

Choose **CFG agreement demo** to inspect a four-block join, explicit-width merge bindings and readable local guards. The worklist retains a register constant only when every retained reachable predecessor agrees. Conflicts remain unknown; incomplete control flow and work limits trigger a declared block-local fallback. The existing `GhidraLab` API and portable investigations expose the same facts. Source types, general SSA/decompilation, larger files and remote-control transports remain future work.


## Bounded agent queries and local route labels (0.9.0)

[Query contract and agent example](docs/API-QUERIES.md) · [qualification](docs/api-query-qualification.json).

`GhidraLab` API 1.1 adds `getSummary`, `searchStrings`, `searchBytes`,
`listFunctions`, `disassembleRange`, `getCandidateGraph`, `getReferences`,
`listAnnotations` and `patchHistory`. Queries return small pages from explicitly
selected current evidence; they do not start analysis or silently switch engines.
Cursors reject changed evidence or a different page session. Byte search has a
per-call scan budget, so a page with no hits may still have a continuation cursor.

API/UI route labels on notes, actual byte changes and staged Ghidra edits survive
IndexedDB and investigation export, with a readable review. They are unverified
labels, never authenticated LLM/human identity. Old unrecorded origin stays
unknown. The last 500 actual byte changes are retained with a disclosed dropped
count; this is not a tamper-proof audit log. Host edits remain NOT APPLIED and no
remote transport, embedded model or host-apply endpoint has been added.

Run `npm run test:queries` (also `BROWSER=webkit`) for the repeatable API-driven
inspection, UI-origin comparison, archive review and disconnected standalone
flow. The owner reports **“Pen works iPad works”** (USER_REPORTED_WORKING, exact build unspecified). Direct physical qualification of this new API build and the detailed task worksheet remain pending.


## Larger files and windowed inspection (0.10.0)

[Contract, memory limits and repeatable probe](docs/LARGER-FILES.md) · [qualification](docs/large-file-qualification.json).

Local uploads/API/Python/workspaces accept up to **32 MiB**. Capstone listings
render **128 rows** with previous/next controls; following a graph/reference/API
selection brings its instruction into view. Hex remains a 256-byte page. Browser
ASCII-string and changed-byte scans are cached by byte identity/revision, so
navigation reuses results and a patch refreshes them.

The Python suite keeps its table/string/entropy caps, and Capstone/IR/Unicorn keep
their existing work and guest-memory limits. Native Ghidra uploads remain 8 MiB.
This mode holds files in memory; streaming/memory mapping, SharedArrayBuffer/heavy
mode and unlimited-size claims remain future work. Large snapshots/exports make
additional copies and depend on browser storage/memory capacity. The owner has
reported iPad and pen usability; the new 32 MiB build is not yet physically qualified.


## Three-stage sprint release (0.11 / API 1.3)

[Current guide](docs/CURRENT.md) · [Scope and exact bounds](docs/THREE-STAGE-SPRINT.md) · [publication record](docs/sprint-publication.json).

This merged release adds PE/ELF guest data mapping, explicit ABI hook summaries,
register/memory trace deltas; isolated restricted Python passes; manual structures
with listing/reference hints; and actual Capstone patch-window comparison. It
also repairs measured repeat-session guest-memory reuse and contains pinned WASM
runtime traps by discarding the instance. Retained before/fix evidence stays beside
the implementation. Wide script integers are transported exactly.

The new **Analysis sprint tools** panel exposes scripts, saved passes, structures,
patch comparison and operand search. Guest loader/hooks/watches are explicit in
Unicorn controls. Source labels and limits remain; these are local interpretations
and bounded models, not a full process debugger, unrestricted Python sandbox,
whole-program type recovery or a full decompiler. Rich investigations use v3;
v1/v2 remain readable and nothing executes on import.

Merged in [PR #11](https://github.com/mitchell-d00/ghidra-browser-lab/pull/11) at `237b59304d10e5836f27ab079770d717fbaa8fa8`; the live app revision is `66154208b53caa01cd43`. The full Chromium/WebKit validation passed on the identical source tree. Publication CI exposed an ink/type layout race; its reproduction, repair and stricter same-task checks are retained in [the ink repair record](docs/sprint-ink-repair.json). The earlier local-only qualification is a historical receipt, not current shipping status.

## Next analysis sprint: 0.12 candidate

[Indirect recovery contract and replay](docs/INDIRECT-RECOVERY.md) describes separate candidate continuations for supported constant indirect jumps and static calls through uniquely mapped read-only image pointers. Original CFG uncertainty, architecture coverage and work limits remain explicit. This branch increment is separate from the published 0.11 release; consult its qualification and Git publication status before treating it as shipped. The readable source module is `indirect-targets.js`; existing build scripts regenerate its worker and standalone copies.
