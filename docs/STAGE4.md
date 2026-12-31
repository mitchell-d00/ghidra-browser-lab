# Stage 4: portable review loop and synthetic qualification

Baseline: merged PR #5, `efaf27808891605c6077cc2f878e48cdc8e72929`.
The suggestion that #5 was unmerged was stale at entry. This slice is a new
version, not a retroactive change to the Phase 3 qualification record.

Stage 4's physical-device measurement remains **NOT_RUN**. The author reported
basic iPad usability of the preceding build; that is not a measured qualification
of this slice, Apple Pencil, Files export/import, offline eviction, or a particular
iPadOS/Safari version. Scripted synthetic tasks below are reproducible UI checks,
not observations of people, a usability score, or a physical-device substitute.

## Reference to annotation

Run Reference map demo → Recover functions → search CYPRESS in Analysis navigator.
Each candidate reference offers:

- **Note reference source**: one tap saves a local note at its exact file offset.
  It names the candidate and evidence, never upgrades it to a verified fact.
  Repeated taps do not duplicate an identical note; the existing 500-note bound
  still applies. These notes do not change the binary or a host project.
- **Stage reference comment · NOT APPLIED**: enabled only with a byte-matching
  Ghidra annotation snapshot, a unique numerically equal source address, and full
  instruction bytes equal in the candidate listing, file, and host snapshot.
  Missing, blocked, ambiguous or differing targets stay unavailable with a reason.
  This stages an EOL comment; the existing reviewed editor still handles names,
  plate comments and points of interest. Existing or staged comment text is
  preserved, with the candidate evidence appended once; overlong values halt.

Review/remove the proposal in Ghidra annotation exchange and export its JSON.
The packet retains the same original SHA-256, exact report fingerprint, expected
values and expected instruction bytes as before. A stale basis rejects the action,
not a silent rebase. There is **no new host-write endpoint**. The unchanged native
script's default dry-run and explicit `--apply`, byte/value checks, transaction,
and quiescent-project-copy limits remain the only host application path described
in [Phase 3](PHASE3.md). Report labels identify the imported producer, not an
independent attestation of that producer.

## Portable investigation v2

Application offline download and investigation export are different packages.
The application ZIP still carries the standalone engine, source ZIP, notices and
all docs. An investigation v2 ZIP has exactly five uncompressed paths:

| Path | Purpose |
| --- | --- |
| `current.bin` | Current inspected bytes |
| `original.bin` | Original bytes for patch comparison |
| `workspace.json` | Full reference/unresolved index, reports and engine/source pins, layout, local notes, address/file-keyed ink with pressure vectors, staged proposal with its basis pins |
| `REVIEW.md` | Readable candidate/reference index, unresolveds, local notes, layout, ink anchor inventory and complete NOT APPLIED proposals; engine pins and file hashes |
| `manifest.json` | Sizes/SHA-256 for all four members, report identities, saved-object counts and separate proposal status |

An ordinary unzip plus text/JSON reader can inspect the saved candidates and
proposals without opening Browser Lab. JSON records use indented code blocks, and HTML/backtick delimiters in user text
are escaped in the review so notes cannot introduce Markdown image/link markup. Full ink vectors stay in the JSON, with their anchors
listed in the review. Reports are saved evidence, **not rerun**; no guest resumes
and no host edit applies on import. Imported report claims are not authenticated
by these hashes. The existing fixed paths, CRC/structure verification and 40 MiB
bound remain. Import also checks a proposal against its retained report and bytes.

The new reader accepts the original four-member v1 archives; a captured Phase 3
archive is a regression fixture. Old v1 readers cannot open a v2 archive. Use the
current app or inspect the five ordinary files; retain an earlier app when exact
old-reader behavior is needed. Base64 workspace JSON remains supported.

## Synthetic users and smoke tests

`npm run test:stage4` drives three explicit task scripts at touch viewports,
using actual embedded Capstone WebAssembly, IndexedDB, file input/download, and
synthetic PointerEvents. Run again with `BROWSER=webkit`. Each engine exercises:

1. Tablet triager: reference recovery/search, one-tap note and deduplication,
   following source, keyboard focus, graph pinch/select/fit, vector pressure and
   anchor persistence, compact/split layout and collapsed-panel restore.
2. Host reviewer: a clearly synthetic report transport fixture, comment staging
   with old text preserved, idempotent repeated tap, exact pins, stale-report
   rejection and mismatched-instruction disabling. No native Ghidra execution is
   claimed by this fixture.
3. Disconnected archive reviewer: a fresh browser context, a standalone page,
   then actual HTTP server shutdown before import. Reference index, layout, ink
   and NOT APPLIED proposals survive import/re-export without worker analysis.
   A separate Python `zipfile`/`json`/`hashlib` process verifies every member hash
   and reads the review without browser app APIs.

The scripts assert no external HTTP requests, no non-GET host requests, no page
exceptions, adequate reference-note hit targets and no page-width overflow at
the exercised viewports. Existing browser, Phase 2 and Phase 3 suites remain
regressions, including fresh Python/Capstone after offline reload, all five
missions, actual Unicorn memory/stop controls, report imports and ink/ZIP restore.
CI retains screenshots, exported fixtures and qualification JSON as artifacts.

No engine or architecture was added. General data flow, Rizin/Pyre/decompilation,
automatic host sync and broader emulation remain future work. No new instruction
class was justified by a measured stopping case; Unicorn's guest-memory and
unsupported-operation boundaries are unchanged.

## First failures stay visible

[Baseline observation](stage4-evidence/baseline.json) records zero direct-note and
zero direct-proposal controls at the CYPRESS reference, and a four-member archive
with no readable review. The original ZIP is
[`tests/fixtures/investigation-v1.zip`](../tests/fixtures/investigation-v1.zip).
Those are feature gaps under this requested task, not a claim that Phase 3 broke
its earlier contract.

[First synthetic run](stage4-evidence/first-synthetic.json) passed the tablet task
but failed a harness assertion requiring pointer pressure to equal decimal 0.7
exactly. Its [archive](stage4-evidence/first-synthetic-investigation.zip) retained
`0.699999988079071`, preserving the browser's float32 PointerEvent representation.
The initial [test source](stage4-evidence/first-synthetic-test.cjs) and
[raw log](stage4-evidence/first-synthetic.log) are retained. The test repair uses
absolute tolerance < 0.000001. No ink code or saved pressure was changed. The [intermediate passing replay](stage4-evidence/pressure-tolerance.json) retains its build manifest; the final UI then added success feedback and was rerun in both engines. This is
a **test-harness correction**, not a physical-pencil repair or a new device pass.
The initial probe also needed system `/usr/bin/chromium` because the default
Playwright Chromium download was absent; that setup failure is not a product test.

CI additionally caught an [import acknowledgment race in the harness](stage4-evidence/ci-import-race.json): waiting for any enabled editor could return before the wrong-byte file finished loading. The unchanged rejection assertion now waits for the expected imported annotation snapshot as well as editor readiness. A deliberate 150 ms file-read delay exercises that window. The [old wait fails under that control](stage4-evidence/old-wait-control.json), while the repaired [Chromium](stage4-evidence/chromium-delayed-import.json) and [WebKit](stage4-evidence/webkit-delayed-import.json) runs pass the same rejection assertion. The [failed CI log](stage4-evidence/ci-first-failed.log) is retained. Cloud artifact download returned 403, so no CI screenshot was retrieved.

The [literal-review Chromium](stage4-evidence/chromium-literal-review.json) and [WebKit](stage4-evidence/webkit-literal-review.json) runs repeated all three tasks after the presentation change; the delayed-import receipts above are the latest harness. Earlier passing receipts remain on their earlier source/app revisions.

Current run/source identities and retained-member hashes are in
[stage4-qualification.json](stage4-qualification.json). See the separate
[physical-device worksheet](STAGE4-IPAD-CHECKLIST.md) for the remaining load tests.
