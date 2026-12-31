# Current workbench — 0.12.0 / API 1.3.0

Release 0.12 adds [bounded indirect-target candidates](INDIRECT-RECOVERY.md). The [release PR #13](https://github.com/mitchell-d00/ghidra-browser-lab/pull/13) records merge status and CI. The original [local qualification](indirect-recovery-qualification.json) remains a pre-publication receipt.

[Open the app](https://mitchell-d00.github.io/ghidra-browser-lab/) · [Offline app ZIP](https://mitchell-d00.github.io/ghidra-browser-lab/Ghidra_Browser_Lab_Offline.zip) · [API reference](JAVASCRIPT-API.md) · [README](../README.md)

This is the current entry point. Phase guides and qualification JSON files record
their own earlier versions; they do not each describe a separate current product.
The tested implementation source is `951ba66dfc5ab457c72e61271497677a2cd026c1`;
release-documentation commits can follow without changing its executable assets.
The executable app revision is `7ae951ce1d26bea05109`. Check the live
[`build-manifest.json`](https://mitchell-d00.github.io/ghidra-browser-lab/build-manifest.json)
for deployment identity. A pending deployment may still serve the previous build.
Documentation-only packages have new ZIP hashes while retaining this executable
app revision when its assets are unchanged. The [0.11 publication](sprint-publication.json)
remains a historical record, not the current release identity.

## What to use

| Task | Current surface | Source and scope |
| --- | --- | --- |
| Inspect, edit and compare bytes | Hex pages, patch controls, original/current window comparison | Browser decoder or explicit Capstone WASM; edits invalidate reports |
| Inspect file structure | Run Python analysis | Pyodide Python; PE/ELF/Mach-O parsers, strings, entropy and symbols |
| Navigate code | Recover functions, Graph, Listing, References, operand search | Capstone plus labeled Browser Lab candidates; x86/x64/little-endian ARM64 |
| Read pseudocode | Pseudocode view | Bounded IR interpretation; opaque forms remain explicit |
| Run a custom inspection pass | Analysis sprint tools, restricted Python | Separate Pyodide worker; bounded read-only dialect, saved templates, no autorun |
| Interpret a record layout | Manual structures and type hints | User interpretation, endian-aware primitives and file-offset bindings |
| Execute a short instruction fragment | Explicit Unicorn initialize/step/run | Guest memory only; optional PE/ELF data maps, explicit modeled hooks and bounded traces |
| Take notes or draw | Notes, POIs, Pen/Arrow/Ellipse | Source/address-keyed vectors and pressure samples; saved with the workspace |
| Drive the same UI programmatically | `window.GhidraLab` API 1.3 | Page-local calls, bounded queries, same shared state and workers |
| Use full host analysis | Optional Real Ghidra bridge or imported matching report | Installed host Ghidra; saved imports are labeled not rerun |

Open a file, run the desired pass, select a function or reference, annotate and
export an investigation. A 32 MiB file ceiling does not mean whole-file recovery.
Recovery retains a 256 KiB window, 64 candidates, 4,096 total instruction visits,
1,024 instructions and 128 blocks per candidate. The [sprint contract](THREE-STAGE-SPRINT.md)
lists script, hook, mapping, structure and diff bounds. The
[analysis-depth audit](ANALYSIS-DEPTH.md) separates those budgets from missing semantics.

## Tablet and offline status

The owner reports **“Pen works iPad works”**: USER_REPORTED_WORKING, tested build
and detailed task sequence unspecified. That is physical-use evidence. Chromium,
headless WebKit and synthetic pen events provide additional, separately scoped
coverage. Detailed current-release iPad/Pencil, pressure/palm rejection and
maximum-memory tasks remain pending in the [worksheet](STAGE4-IPAD-CHECKLIST.md).

For iPad, start over HTTPS and wait for **Offline app cache ready** before
disconnecting. The application ZIP contains a standalone HTML and corresponding
source/notices. An investigation ZIP is a different export: current/original
bytes, workspace, readable review and hash manifest. Rich investigations use v3;
the reader still accepts v1/v2. IndexedDB saves are browser-local. Import does
not run a script or resume a guest.

## Maintain source, regenerate delivery

Edit the source modules, then rebuild the distribution. Do not hand-edit embedded
code in `Ghidra_Browser_Lab.html`, `dist/` or `site/`.

| Source | Responsibility |
| --- | --- |
| `index.html`, `style.css`, `app.js` | UI shell, application state and integration |
| `workbench.js`, `graph-view.js`, `ink.js` | Candidate navigation, graphs and vector annotations |
| `lab_analysis.py`, `analysis_scripts.py` | Shared Python inspection and restricted pass interpreter |
| `capstone-analysis.js`, `bounded-ir.js`, `indirect-targets.js`, `unicorn-analysis.js` | Decoder/recovery, bounded IR, indirect-target candidates and explicit guest execution |
| `sprint-ui.js`, `analysis-tools.js` | Script/type/diff UI and local analysis utilities |
| `lab-api.js`, `lab-queries.js` | Supported command validation and bounded result queries |
| `workspace.js`, `investigation.js` | Persistence validation and portable evidence |
| `bridge/`, `launch.py` | Optional installed-Ghidra connection and native scripts |

```sh
python3 tools/build_python_runtime.py
python3 tools/build_standalone.py
python3 tools/build_standalone.py --check
python3 tools/build_distribution.py
```

The runtime builder embeds the actual Python modules, workers and pinned WASM.
The standalone builder assembles UI modules; `--check` catches drift. The
distribution builder derives static assets, source/offline ZIPs and their
`build-manifest.json`. CI repeats the build and relevant checks. Documentation
edits are also rebuilt into the downloadable source and offline packages.

This matches the verified build-from-source approach in
[Combined MPLPB's runtime builder](https://github.com/mitchell-d00/Combined-MPLPB-A-closed-local-ledger-of-pages-that-answers-only-from-those-pages/blob/3ff6fb56444e300c29a6e52d6a78d78d0e84dba0/tools/build_browser_runtime.py):
actual source files plus a pinned Pyodide runtime and content hashes generate a
standalone delivery. The two projects have different engines and contracts.
Regeneration prevents editing duplicate delivery copies. Dense source formatting
and shared UI state remain distinct review concerns; rebuilding alone does not
remove them. Future source cleanup should preserve API envelopes, revision
invalidation, workspace compatibility and byte-identical fixture results.

## Evidence and history

| Read when needed | Record |
| --- | --- |
| Current source, checks and deployed build identity | [Release PR #13](https://github.com/mitchell-d00/ghidra-browser-lab/pull/13), live build manifest above |
| Current local qualification, capability gaps and retained repairs | [Indirect recovery](INDIRECT-RECOVERY.md), [original local receipt](indirect-recovery-qualification.json) |
| Previous 0.11 shipping identity | [Historical publication](sprint-publication.json) |
| Inherited script/guest/type limits | [Sprint contract](THREE-STAGE-SPRINT.md) |
| Ink/type first CI failure and repair | [Repair receipt](sprint-ink-repair.json), `sprint-evidence/ci-ink-*` |
| Earlier implementation checks and failures | [Validation history](VALIDATION.md), [original local sprint receipt](sprint-qualification.json) |
| Earlier workbench stages | [Phase 2](PHASE2.md), [Phase 3](PHASE3.md), [Stage 4](STAGE4.md), [larger files](LARGER-FILES.md) |
| Re-entry without private chat memory | [Continuity boundary](CONTINUITY.md) |

Historical failures and original NOT_RUN fields remain at their pins. Later
repair, merge, deployment and user observations are separate records.
