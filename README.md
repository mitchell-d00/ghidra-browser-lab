# Ghidra Browser Lab

[Open the workbench](https://mitchell-d00.github.io/ghidra-browser-lab/) · [Full offline ZIP](https://mitchell-d00.github.io/ghidra-browser-lab/Ghidra_Browser_Lab_Offline.zip) · [Standalone HTML](https://mitchell-d00.github.io/ghidra-browser-lab/Ghidra_Browser_Lab.html)

A touch-friendly static binary-inspection workbench with real Python in the browser and an optional installed-Ghidra connection. Open the site in iPad Safari, choose a file, and press **Run Python analysis**. No Python installation, account, server, or CDN is required for this everyday path. Nothing executes the inspected program.

## Three capability levels

| Result label | Execution | Available tools |
| --- | --- | --- |
| **Browser decoder** | JavaScript on the device; always available | Hex editor, limited x86 decoder, heuristic pseudocode, ASCII strings, patches and binary export; the original four challenges |
| **Pyodide Python** | Pinned CPython/WebAssembly in a Web Worker on the device | PE, ELF and thin Mach-O structures, sections, segments, file-backed entry points, symbols, PE imports/exports, ASCII and ASCII-range UTF-16 candidates, magic bytes, entropy profile, wildcard byte search, limited linear x86 decoding, patch comparison and JSON reports |
| **Real Ghidra** | Optional localhost bridge invoking an independently installed Java Ghidra | Actual instruction listings and decompilation, signatures, parameters/locals, callers/callees, references to function entries, basic blocks/destinations, symbols and memory regions |

The Python worker runs **the same `lab_analysis.py` implementation used by the CLI**. It is not a JavaScript imitation of Python or a port of Ghidra. Python and Ghidra results occupy separate labeled sections. A Python startup failure stays visible; it never becomes a claimed Ghidra result. Saved/imported reports say **not rerun**.

## iPad and offline use

1. Open the HTTPS workbench and choose **Unicode Trail** to try the new Python mission. Run Python, find the UTF-16 marker, then verify the answer. The original Vault, Signal Gate, Branch Flip and Hidden Marker missions remain available without Python.
2. Use **Open file** with the iPad file picker. Files are limited to 8 MiB. Run Python, optionally with a byte pattern such as `48 ?? C3`. `??` matches one byte; this is not a regular-expression console.
3. Annotate locations as file offsets or program addresses. The hex editor always uses **file offsets**; program virtual addresses in reports are separate.
4. Wait for **Offline app cache ready** before disconnecting. The static deployment caches its local Python runtime and app files. First-time Python startup takes longer than later runs. Stop terminates the worker; the next run starts a new one.
5. Export a workspace backup. IndexedDB stores the current bytes, original bytes, annotations, analyses, view and journal; named snapshots keep separate investigations. Storage belongs to this browser profile and origin. Browser eviction, clearing site data, or private browsing can remove it; there is no cloud sync.

The full offline ZIP includes `Ghidra_Browser_Lab.html`, README and license. The HTML embeds the Python runtime, application code and runtime license notices; it needs no sibling runtime files. Local `file://` loading depends on the browser/file viewer's WebAssembly, Worker and storage policies. **For iPad, HTTPS followed by the offline-ready indicator is the supported starting path.** Files/Quick Look is not a full Safari execution environment. A lightweight HTML without Python is also generated explicitly; it never silently substitutes for the full edition.

An imported report's SHA-256 must match the loaded bytes. This prevents accidental file/report mismatch; it does **not** authenticate who produced an imported report. Saving a report is not a new analysis run.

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

The first build downloads **Pyodide 314.0.7**, verifies the pinned core archive SHA-256, and bundles its CPython 3.14.2 runtime, standard library, worker and shared analysis module. No `micropip`, remote packages or arbitrary Python console are enabled. Later builds can use `--core-archive PATH` with the same pinned archive. The bundle records per-file hashes and verifies the runtime assets and Python source before execution.

- `dist/python-runtime.bundle.js`: generated local bundle; ignored in Git.
- `Ghidra_Browser_Lab.html`: committed full, self-contained artifact.
- `site/`: deployable static directory, service worker, full and lightweight HTML, offline ZIP, notices and `build-manifest.json` with artifact hashes.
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

The parsers are bounded inspection helpers, not complete loaders. ELF extended numbering and dynamic-linker resolution, Mach-O universal slice selection and LC_UNIXTHREAD entry decoding are not implemented. Symbol and import tables may be absent or stripped. UTF-16 scanning currently recognizes printable ASCII-range characters encoded as UTF-16; overlapping candidates are possible. Entropy describes byte distribution and establishes neither encryption nor maliciousness. The small Python and browser decoders leave unsupported bytes as `db`; neither provides Ghidra-quality disassembly or decompilation.

Reports cap tables at 512 rows and patterns at 512 hits. The Ghidra export caps 50 functions, 120 instructions/function, 256 references/blocks/call links/variables per function and 512 symbols/memory regions. It reports truncation. Decompilation has a five-second per-function budget; the overall bridge invocation is bounded at 360 seconds. The UI rejects delayed reports after the loaded bytes change.

```sh
npm ci
npm test
npx playwright install --with-deps chromium webkit
# Build the runtime/distribution first:
npm run test:browser
BROWSER=webkit npm run test:browser
# Optional, actual native installation (also requires gcc for the owned fixture):
GHIDRA_HOME=/path/to/ghidra python3 tests/native_ghidra_smoke.py
```

Browser checks use actual Pyodide, compare its report against native Python, restore IndexedDB annotations, check stale-result rejection and patch invalidation, and exercise offline and self-contained HTML operation at a touch viewport. Native qualification compiles the repository's own C fixture **without executing it**, then checks the actual Java exporter and Ghidra decompiler. Mocked bridge failure controls are separate from that real native check. See [validation record](docs/VALIDATION.md) for observed coverage and limits. Headless WebKit is useful coverage; it is not a physical iPad Safari certification.

## License and provenance

Lab source: MIT. Pyodide: MPL-2.0; CPython and its bundled standard library retain their included notices under [`browser/licenses/`](browser/licenses/). These notices are also embedded in the full HTML. The runtime core is pinned to SHA-256 `2abdcc2e35208af406e07724cffa85bc582ced97e9028383ecf5462541393f95` from the [official release](https://github.com/pyodide/pyodide/releases/tag/314.0.7). Runtime notices originate from the Pyodide license and CPython 3.14.2 license; they do not relicense third-party components.

Ghidra is an NSA project released under Apache-2.0. This independent front end is not an official Ghidra/NSA product. Its optional connector uses an independently installed Ghidra. Do not expose the local development bridge to the internet; inspect hostile files only in a suitable disposable environment.
