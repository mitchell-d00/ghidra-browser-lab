# Stage 4 physical iPad/Pencil worksheet — user report and task qualification

## User observation received during API 1.1 development

The project owner reported: **“Pen works iPad works.”** Record this as
**USER_REPORTED_WORKING** for iPad and pen usability. The device/software versions,
exact build/commit and task sequence were not specified. Credit belongs to the
user's physical testing; this observation is separate from automated WebKit.
It does not identify an exact API 1.1 or later release as the build tested. Later merges do not change the scope of this physical report.

The detailed rows below remain unqualified until their individual observations
are recorded. No historical result or retained failure is overwritten.

## Detailed task worksheet

Do not fill PASS from Chromium, headless WebKit, synthetic pen events or a prior
build. Keep first attempts, including misses/second taps, next to any fixes.
A user may report basic usability without qualifying every row below.

Record before starting:

- Device/model, iPadOS and Safari versions, Pencil model, keyboard if any.
- URL and app revision from build-manifest.json; standalone/offline ZIP SHA-256
  when used. Save that exact package and source revision.
- Orientation/window dimensions, zoom, input method, network/storage conditions.
- Owned sample name/hash; original bytes, saved notes and pre-test workspace ZIP.

| Task/load | First observation | Status |
| --- | --- | --- |
| Open owned file with Safari picker, recover graph and select/follow block | Pending | NOT_RUN |
| Pinch/pan/fit while selected; graph/listing/hex agree on location | Pending | NOT_RUN |
| Search CYPRESS, note source in one tap, repeat without duplicate | Pending | NOT_RUN |
| Native Pencil pen/arrow/ellipse, light/heavy pressure, lift/cancel/palm | Pending | NOT_RUN |
| Ink remains tied to row/address after scroll, zoom, rotation and reload | Pending | NOT_RUN |
| Compact/split/collapsed arrangements survive named save/reload | Pending | NOT_RUN |
| Matching host snapshot stages comment as NOT APPLIED; inspect old/new text | Pending | NOT_RUN |
| Changed report blocks export; no silent restage | Pending | NOT_RUN |
| Wait for matching offline-ready revision; airplane mode; reload and fresh analysis | Pending | NOT_RUN |
| Save investigation to Files; inspect REVIEW.md externally; reimport in a fresh context | Pending | NOT_RUN |
| Reference index, notes, ink, pins, layout and NOT APPLIED state survive round trip | Pending | NOT_RUN |
| Observe relaunch/storage retention and document any eviction or quota limit | Pending | NOT_RUN |

For every attempt record timestamp, task/step, expected and observed behavior,
first screenshot or screen recording, taps needed, specimen/package hashes, and
exported after-state. A break and a hold are both observations. For a repair,
retain the old record, pin the changed revision, and repeat the same task and
conditions; explicitly list any changed conditions. Leave untested rows NOT_RUN.
