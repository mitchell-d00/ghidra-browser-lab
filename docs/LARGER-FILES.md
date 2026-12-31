# Larger bounded local inspection — application 0.10 / API 1.2

This slice extends the 0.9 / API 1.1 contract, merged in PR #9 at
`92880cff3a7d868b08793fdb469bb3a2a4b7e5fb` (same source tree as its qualified head
`b4edbcb9fc215ac052b8e9f42bd57cb134fd762c`). Source pins and prior failures remain
available; an input-limit extension does not convert an old deliberate refusal
into an old implementation defect.

## Current bounds

| Surface | Bound and behavior |
| --- | --- |
| Local file/API input, shared Python analyzer, worker, workspace binary | 1 byte–32 MiB; oversized input is refused. Addresses and offsets above the old 8 MiB boundary remain inspectable. |
| Native Real Ghidra bridge | Existing 8 MiB upload bound. A larger local file is not posted to the bridge; UI explains the separate limit. No new host write path. |
| Investigation ZIP / base64 workspace JSON import | 128 MiB encoded/container limit; each binary entry ≤32 MiB, fixed stored ZIP members, CRC/SHA checks and no untrusted archive path expansion. Old v1/v2 investigations within their original bounds still read. |
| Browser hex | Existing 256-byte page; late selection selects its page. |
| Capstone listing DOM | At most 128 instruction rows for the selected candidate, with previous/next controls when necessary. Selecting a late instruction, reference or graph location chooses the corresponding window. |
| Browser scan cache | One current bytes/original/revision key, retained ≤200 ASCII candidates and changed-byte count. Navigation uses cached data; a new bytes reference, original reference or revision recomputes it. |
| Python analysis | Full supplied file under the new byte bound; existing 512-row tables / per-encoding string caps, 512 pattern matches and at most 64 entropy samples. No new parser semantics. |
| Capstone / IR / Unicorn | Prior executable-range, instruction, block, candidate, transfer, timeout, guest-memory and blocked-operation limits remain. A larger file is not whole-file recovery or a larger guest. |
| Query results | API 1.1 page/UTF-8/scan limits unchanged. The API 1.2 offset range extends to the new local file bound. |

The implementation is in-memory, not a streaming or memory-mapped file system.
Original/current data, worker transfers, Python filesystem inputs, IndexedDB,
JSON/base64 and ZIP operations can create additional copies. 32 MiB is an explicit
implementation ceiling, not a guarantee that every iPad/storage condition can
complete a maximum-sized session. Export backups; storage quota/eviction remain
browser-controlled. No SharedArrayBuffer, extra-worker heavy mode or new
cross-origin-isolation requirement is added.

The cache records counts on `GhidraLab.status().result.browserInspection`, without
exposing mutable application internals. A scan count is diagnostic, not a timing
or whole-file semantic proof. The browser ASCII scan retains its original cap and
text truncation; use explicit Python analysis for the stronger saved string report.

Listing pagination is a render window over the saved candidate instructions. It
does not rerun or discard analysis. `disassembleRange` queries the saved report
independently of that window. Source labels, high 64-bit address strings, file
keys, POIs and vector marks remain separate from screen positions. A saved late
selection reopens in its window after restore. Graph rendering retains its prior
128-block bound; general graph or pseudocode virtualization is not implemented.

## Repeatable owned probe

Run from source after building the pinned runtime:

```sh
npm test
npm run test:large
BROWSER=webkit npm run test:large
node tools/replay_large_boundary.cjs
```

The browser probe creates a 9 MiB + 1,024-byte zero-filled specimen **inside the
page**, puts 800 NOPs and RET at file offset 9 MiB, then adds an ASCII note. It
selects an explicit x86-64 range with exact high base `0xffff800000001000`.
It records load/navigation/Python/recovery times as observations, not portable
performance thresholds. It checks:

1. New capabilities and >32 MiB refusal before replacing current bytes.
2. Twenty navigation actions without a new browser scan; actual Python string
   search and Capstone recovery above the previous boundary.
3. At most 128 rendered instruction rows, touch previous/next, exact address and
   automatic off-page selection.
4. Acknowledged IndexedDB reload of a late selection/annotation.
5. Late expected-byte patch, report invalidation, one scan refresh and bounded
   search at that high file offset.
6. More than 18 MiB investigation export, independent Python ZIP/member-hash and single-byte-diff review, and import with original and patched bytes,
   followed by fresh worker recovery in a standalone page after actual server
   shutdown. No model, OS process loader or automatic host action is involved.

Node controls separately accept the exact 32 MiB workspace boundary, reject one
byte above it, check API/query offsets, cache reuse/invalidation and a >8 MiB
archive round trip. Python checks the new ceiling and a late pattern/string/change
record in an owned >9 MiB input. The browser fixture is not a maximum-32-MiB
physical device measurement. User-reported iPad/pen usability remains credited
with its tested revision unspecified; direct physical testing of this build is
NOT_RUN.

## Boundary and development records

[Isolated boundary replay](large-evidence/boundary-replay.json) retains the frozen
API 1.1 load validator and compares it to the current validator on the same owned
9 MiB input. Only its load-validation path is exercised; current query definitions
initialize that frozen module. It is not a reconstruction of an old complete
UI/runtime session. The old rejection qualified under its own 8 MiB contract.

[First fixture-length stop](large-evidence/first-fixture-length-stop.log): a Python
fixture assigned 17 bytes to a 16-byte slice, growing the bytearray. The corrected
fixture uses `len(note)` and retains the intended input size. No parser repair was
needed. [First browser locator stop](large-evidence/first-browser-locator-stop.log):
the driver used the wrong investigation-export ID and left a separately pending
download promise. The corrected driver uses the actual control and a jointly
awaited `Promise.all`. These records are harness corrections, not alleged product
regressions. Current before/after bytes and engine/source pins travel in the
investigation; qualification logs identify the tested implementation.
