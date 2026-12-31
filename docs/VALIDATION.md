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
