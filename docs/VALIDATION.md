> Phase 3's first slice adds a bounded reference index, persistent tool layouts and
> reviewed native annotation exchange. See [Phase 3 guide](PHASE3.md) and
> [qualification](phase3-qualification.json). Historical Phase 1/2 pins below remain
> separate from the new source and real-host checks.

> The sections below retain the Phase 1 historical record under its original pins.
> Phase 2 adds explicit Unicorn guest execution and richer Mach-O inspection; see
> [Phase 2 bounds and retained fixes](PHASE2.md) and
> [Phase 2 qualification](phase2-qualification.json).
> User report: basic iPad loading/use worked in the ChatGPT in-app browser.
> Physical Pencil, full Safari-app testing, offline reload and new stepping remain NOT_RUN.

# Workbench validation record

This record distinguishes executed checks from deployment availability and physical-device coverage. The Python suite and browser runtime are bounded static analyzers; nothing here executes an inspected program.

## Executed locally

| Check | Observed result |
| --- | --- |
| Original Node analyzer suite | PASS: headers, strings, decoder, patching, heuristic pseudocode and all four original missions |
| Python unit and bridge-control checks | 17 passed, Python 3.12 |
| Chromium touch viewport | PASS: actual Pyodide mission, native/WASM report equality, IndexedDB restore, literal annotation rendering, snapshots, workspace export/import, patch invalidation, delayed-result rejection, cached offline reload and self-contained HTML |
| WebKit touch viewport | PASS: same Python/storage/export/touch checks; offline reload and Python execution with the local HTTP server shut down |
| Real Ghidra | PASS: Ghidra 12.2, JDK 25, GCC-owned ELF fixture; Java exporter compiled and ran, decompilation, signatures/variables, callers/callees, entry references, blocks, symbols, memory, input SHA-256 binding |

The native fixture yielded 18 functions, 90 symbols, 39 memory regions and four basic blocks in `helper`. These are fixture inventory counts, not broad accuracy claims. The owned fixture is [`tests/fixtures/workbench.c`](../tests/fixtures/workbench.c); it is compiled with `-g -O0 -fno-inline` and is never run. `tests/native_ghidra_smoke.py` writes the fixture, actual report and qualification JSON under ignored `test-results/native/`. Rebuilds may differ with compiler, debug paths or Ghidra versions.

The browser tests use Playwright 1.62.1 at 820 × 1180 with touch enabled. They run actual embedded Pyodide, not a mocked positive Python response. Native Python and WebAssembly results must match exactly after removing the browser runtime label. Real Ghidra qualification is opt-in and separate from mocked process failure controls.

The self-contained HTML was loaded through HTTP and then analyzed without further HTTP requests. This environment's Chromium policy blocks local `file://` navigation. Local-file execution is **not qualified** here. Set `TEST_FILE_URL=1` to exercise it where browser policy permits. On iPad, start from HTTPS and wait for the offline-ready indicator.

Physical iPad/iOS Safari testing: **NOT_RUN**. Headless WebKit does not establish compatibility with every iPadOS version, Files preview, storage quota or eviction policy. A physical iPad check should open a binary with the file picker, run Unicode Trail, save/reload notes, disconnect, reload, rerun Python and export/reimport a workspace.

## Failure controls and repairs retained in the implementation

- Pyodide initially failed because its loader supplied a `URL` object. The worker now handles URL, string and Request inputs; the actual-WASM browser check exercises startup.
- A prior “saved” message could remain visible during a newer pending save. The UI now marks it pending immediately and confirms only the latest completed IndexedDB transaction; the reload/annotation check waits for that acknowledgment.
- The initial generated service worker had an invalid cache-key string. The generator was repaired; CI syntax-checks the output and actually tests an offline reload.
- JSON exported from the browser normalized negative zero differently from native Python. Entropy now canonicalizes zero in the shared engine; exact native/WASM report parity checks the fix.
- Bridge failure controls reject nonzero native exits even if an output file exists, and reject wrong report schemas. Uploaded-byte SHA-256 is assigned by the server, not accepted from an upload header. The browser rejects delayed results after a byte revision changes and rejects imported reports whose digest differs. Both browser engines also imported the actual native fixture report, displayed its call links and blocks, and rejected it after a byte patch.
- The first GitHub clean-checkout build failed the standalone freshness check because embedded license dictionary order depended on filesystem enumeration. Bundle JSON now uses canonical key ordering; the same clean-checkout freshness gate remains required.
- Stop during the initial bundle download now invalidates that startup generation; the cancellation control verifies that a delayed load cannot start a worker after cancellation.
- WebKit's Playwright network-emulation mode returned an internal reload error and stalled a fresh module worker. The offline qualification therefore shuts down the actual HTTP server instead. This preserves the offline requirement without treating an emulator failure as a product pass. Chromium also passes Playwright's offline mode.

WebKit required shared libraries not installed on this Cloud machine. They were downloaded and extracted into a task-local directory; the test used a task-local launcher to retain that library path. CI uses Playwright's normal `install --with-deps` setup. No Ghidra or JDK binaries are committed.

## Reproduce

See [README build and checks](../README.md#limits-and-verification). Build receipts record the pinned Pyodide archive and per-asset hashes. The distribution's `build-manifest.json` records app assets, full HTML and offline ZIP digests. CI rejects a stale committed full HTML. These establish artifact identity, not provenance of arbitrary imported reports or universal analyzer correctness.

## Phase 1 workbench (0.3.0)

The middle tier now contains separately labeled Pyodide Python and Capstone WASM engines in the same Worker. The source/asset identities and observed results for this slice are retained in [phase1-qualification.json](phase1-qualification.json). These are static-analysis and interface checks, not a new model study or an execution attestation for imported reports.

Executed locally:

- Original browser analyzer/mission suite, cancellation control, 17 Python/unit bridge controls: PASS. All original five missions remain. The ARM64 branch demo is additional sample input, not a replacement mission.
- Actual pinned Capstone WASM on owned x86, x86-64 and ARM64 bytes: PASS. Checks cover the adapter's next-instruction/range/group interface, high 64-bit addresses, direct-call candidates, conditional blocks, a self-loop, explicit indirect destinations, mapped executable ranges, a distant entry beyond the first 256 KiB, invalid offsets/alignment and work limits.
- Chromium and headless WebKit at touch viewports: PASS. Actual worker analysis, candidate previous/next navigation, a complete high address in the listing, graph pan/pinch/zoom/tap-follow, point-of-interest highlights, pen/arrow Pointer Events, floating-point pressure retention, temporary ink hiding, compact/side-by-side layout, named project restore, annotation safety, and investigation ZIP round trip were exercised.
- Version-specific offline readiness: PASS. The activated worker acknowledges the expected build only when all app assets are cached; a request for a different revision returns `ready: false`. Fresh Python and Capstone operation after disconnected reload passed. WebKit's server is shut down rather than using its failing offline-emulation mode.
- Full HTML: PASS over HTTP followed by disconnection, with actual Python and ARM64 Capstone startup and no subsequent HTTP requests. Local-file navigation remains unqualified because of the Cloud browser policy.
- Saved Real Ghidra report regression: PASS in both engines, including hash mismatch rejection after a patch. `bridge/WebExport.java` and `launch.py` are unchanged from the previously qualified Ghidra 12.2 exporter; this slice does not claim a new native Ghidra invocation.
- Investigation format controls: PASS for original/current bytes and annotation/ink preservation, fixed ZIP paths, duplicate/structure/size restrictions, CRC and manifest SHA checks, stale report rejection and source labels. Reports in the manifest are explicitly included reports, not rerun claims.

Physical iPad Safari, physical Apple Pencil, palm rejection, stylus latency and a larger-than-8-MiB file budget remain **NOT_RUN**. Emulation, symbolic execution, arbitrary scripting, fat Mach-O slice selection, deeper Rizin/Pyre integration and Ghidra writeback remain **NOT_IMPLEMENTED**.

Failure controls retained for this slice:

1. The selected package's JavaScript architecture-detail reader returned inconsistent data. The adapter uses Capstone's qualified C API v5 instruction prefix and native group queries, with explicit cleanup, rather than publishing those inconsistent detail fields. The prebuilt package, wrapper source and reported upstream submodule are pinned separately.
2. The first range budget could omit a distant valid entry. Automatic recovery now prioritizes a bounded window around the requested/header-derived entry; the distant-entry fixture qualifies the repair. Indirect/out-of-window targets stay unresolved.
3. Smooth page scrolling could move the target during an immediate post-navigation drawing gesture. Workbench jumps are now immediate, toolbar height informs scroll padding, and the touch/ink checks exercise the resulting stationary surface.
4. Pointer pressure is a browser floating-point value: the original exact `0.7` test was corrected to allow native precision while requiring that pressure data survive export. Zero-pressure lift-off samples are retained as zero rather than replaced by a fallback value; the pen-event ZIP round trip checks that case too.
5. Adding a toolbar Fit graph button made an old unscoped test locator ambiguous. Tests now distinguish the graph-region button from the sticky-toolbar control and exercise both.
6. Offline readiness now requires a build-specific worker/cache acknowledgment, with visible asset-count progress; an older active registration alone is insufficient.
7. Application ZIP entry timestamps and modes are fixed for reproducible packaging. Investigation ZIPs likewise use fixed metadata; hashing establishes content identity, not who created a report.

[Return to the README](../README.md) · [Continuity and public re-entry](CONTINUITY.md). Executable checks above do not by themselves establish fresh search-only reconstruction; that continuity experiment remains NOT_RUN for this lab.

## Stage 4: synthetic review and archive flows

See [Stage 4](STAGE4.md), its [qualification receipt](stage4-qualification.json) and retained first failure beside the test-harness correction. The three scripted task flows are synthetic UI measurements, not a human usability study. Physical iPad/Pencil remains NOT_RUN; use the [worksheet](STAGE4-IPAD-CHECKLIST.md). Earlier phase qualifications keep their original scope and pins.

## Bounded IR and public automation API

The [IR guide](BOUNDED-IR.md), [API contract](JAVASCRIPT-API.md), and [qualification receipt](analysis-api-qualification.json) describe the post-Stage-4 slice. The API-only browser driver uses actual Python/Capstone/Unicorn and completes after disconnection. Block-local arithmetic has 67 finite actual-Unicorn parity specimens, not general CPU-semantic proof. The first ready-worker cancellation failure and generation-guard repair are retained. Physical iPad/Pencil and a fresh native Ghidra invocation remain NOT_RUN.

## Bounded CFG agreement and local guards

See [CFG-DATAFLOW.md](CFG-DATAFLOW.md) and [cfg-qualification.json](cfg-qualification.json). The slice extends the pinned v1 baseline with declared agreement/fallback behavior and schema v2, retaining an isolated before/after external-edge module replay. The 152 concrete Unicorn path checks are separate from the prior 67 arithmetic specimens. Physical iPad/Pencil and fresh native Ghidra execution remain NOT_RUN.


## Bounded API queries and origin records (0.9 / API 1.1)

See [API-QUERIES.md](API-QUERIES.md) and [api-query-qualification.json](api-query-qualification.json).
New reads are paginated, UTF-8 byte bounded and evidence/session bound. Retained
route labels on notes, patches and NOT APPLIED proposals are unverified claims,
not authentication. The repeatable task uses actual Python/Capstone, UI-origin
comparisons, independent ZIP review and a disconnected standalone page. Earlier
unit/native/browser contracts remain regression targets; no new emulator or
analysis architecture is claimed.

The owner subsequently reported **“Pen works iPad works.”** Current observation:
USER_REPORTED_WORKING for iPad and pen, exact tested revision unspecified. This
additive report does not rewrite earlier pinned NOT_RUN receipts. Direct physical
testing of the current release and detailed pressure/palm/storage/task
qualification remain pending in the [worksheet](STAGE4-IPAD-CHECKLIST.md).


## Larger local files and listing windows (0.10)

See [LARGER-FILES.md](LARGER-FILES.md) and [large-file-qualification.json](large-file-qualification.json).
The new bounded local file path accepts 32 MiB, keeps the native bridge at 8 MiB,
and renders Capstone instructions in 128-row windows. Cache diagnostics distinguish
navigation reuse from revision invalidation. The repeatable owned input places
code above 9 MiB and exercises real Python/Capstone, exact addresses, late patches,
annotations, IndexedDB and offline archive/worker re-entry. Upper-limit acceptance
in Node/workspace controls is separate from the >9 MiB browser probe. Neither
establishes physical iPad capacity, streaming, full-binary recovery or new emulator
semantics. Earlier qualification files remain the historical pins they describe.


## Three-stage sprint release (0.11)

See [THREE-STAGE-SPRINT.md](THREE-STAGE-SPRINT.md) and [sprint-qualification.json](sprint-qualification.json).
The guest-memory repeat-instance baseline/fix, ordinary guest versus WASM engine
fault classification, restricted AST tests, wide-integer transport, manual
structures and rich archive pins have separate bounded checks. Real native
backend cases and intentionally injected faults are distinguished. Earlier
qualifications retain their original scope; no physical iPad/pen or native
Ghidra success is inferred. The local candidate was subsequently repaired, merged and deployed: [publication record](sprint-publication.json) and [ink repair receipt](sprint-ink-repair.json). The full GitHub Chromium/WebKit suite passed on the tested head, whose tree matches merge `237b59304d10e5836f27ab079770d717fbaa8fa8`. Start with [CURRENT.md](CURRENT.md) for the current state; the phase receipts retain their historical scope.

## 0.12 indirect recovery

The [original local qualification](indirect-recovery-qualification.json) pins actual source hashes, 35 controlled Capstone analyses, same-input 0.11 comparisons, isolated before/after alias/cache defect replays, all existing browser suites and the new flow in Chromium/WebKit, archive refusals and disconnected standalone recovery. The [contract](INDIRECT-RECOVERY.md) distinguishes generated source maintenance, candidates versus proven edges, read-only pointer rules and unchanged work budgets. This is the original local qualification; [release PR #13](https://github.com/mitchell-d00/ghidra-browser-lab/pull/13) records subsequent publication/check status. Physical 0.12 testing remains separate. Earlier receipts remain unchanged.
