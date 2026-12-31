# Phase 2: real Unicorn fragments and Mach-O inspection

Phase 2 preserves the five missions, browser decoder, Pyodide analysis, Capstone
candidate recovery, graphs, vector ink, investigations and optional Real Ghidra
bridge. Phase 3 remains a roadmap: deeper recovery, scripts, Rizin/Pyre and host
name/comment writeback are not implemented here.

## Explicit emulation

Load **arithmetic demo**, then **Initialize / reset guest**, then **Step
instruction** or **Run bounded**. The real pinned Unicorn engine executes x86,
x86-64 and ARM64 instructions. Capstone describes each step; the app does not
replace Unicorn semantics with a small handwritten instruction whitelist.

The runner uses architecture/start/address from the candidate-function controls.
For raw bytes choose an architecture explicitly. A fragment is at most 65,536
bytes within the chosen executable range; the default is up to 256 bytes. Raw
address zero is relocated to guest 0x100000 and visibly labeled. Other addresses
are retained, including qualified high 64-bit addresses. ARM64 is little-endian
and four-byte aligned. Code is RX; stack at 0x70000000 and scratch at 0x71000000
are each 64 KiB RW. Other memory is unmapped. Return-to-zero is the initial
synthetic return sentinel. The UI can edit registers and read guest memory, and
write at most 256 bytes within stack/scratch. These edits never patch the file.

Select an instruction/hex byte and toggle a breakpoint. Breakpoint annotations
are file-offset keyed and converted to guest addresses only within the initialized
fragment. Run stops before them; resuming from a breakpoint permits that current
instruction once. Points of interest remain separate static annotations.

There is no process loader, relocation/import resolution, OS, system call, file
or network service. Interrupt, privileged and selected OS/trap instructions are
blocked before execution. This is not a complete instruction security classifier
or a sandbox for running arbitrary software. Calls outside mapped fragment state
and invalid memory accesses stop visibly. A fault may partially modify guest
registers/memory; reset before continuing from a fault. The last 512 completed
instructions are retained; batches allow 1–500 instructions, sessions 10,000.
The 1.5-second batch budget is checked between instructions. The published WASM
cannot use Unicorn's thread-based native timeout: it was attempted and aborted
with `qemu_thread_create: Not supported`. Each native call therefore uses count=1
and timeout=0. The UI's Stop and 30-second RPC timeout terminate the worker if a
native call stalls. A worker kill loses unreported guest state; the displayed
trace is only the last reply. It also stops Python/Capstone work in that worker.

Workspaces and investigation ZIPs include hash-bound Unicorn reports, source pins,
architecture, fragment mapping, register state, breakpoints and trace. They do not
include a resumable guest VM; restoring or importing never executes instructions.
Changing file bytes or architecture/slice/start settings requires explicit guest
reinitialization. The UI labels current execution separately from a saved report.
Shortcuts outside text fields: Alt/Option+I initialize, +S step, +R run, +B toggle
breakpoint. All actions also have touch controls at least 44 pixels high.

## Mach-O

Python now inspects thin 32/64-bit and FAT/FAT64 universal directories in both
byte orders. Slice bounds/alignment/CPU identity and overlap are checked. Universal
files have **no automatically selected slice**. Run Python to list slices, choose
one explicitly, then rerun Python, Capstone or Unicorn. Section/segment/entry and
command offsets for selected slices remain whole-container file offsets. Reports
retain the whole input SHA-256 plus each slice SHA-256 and selected slice identity.

The parser reads LC_MAIN, x86-64/ARM64 LC_UNIXTHREAD entry state, UUID,
LC_BUILD_VERSION/minimum versions, dylib dependencies, RPATH and bounded symbol /
undefined-import records. It records encryption state and linkedit ranges. It does
not decrypt anything, verify signatures, apply relocations, decode dyld binding /
export tries or chained fixups, or load an iOS application. Declared encrypted code
is unavailable to Capstone/Unicorn, even with manual architecture settings.

## Retained defects and corrections

- Phase 1's disassembly request attempted to unlink `/original.bin` even though
  disassembly did not create it. That could post a second error after a successful
  result and skip global cleanup. Cleanup now checks each path and always removes
  request globals. Actual browser tests send repeated analysis/disassembly calls.
- The attempted Unicorn native timeout is unavailable in this WASM build; the
  limitation and replacement bounds are documented above, not silently ignored.
- An actual browser test exposed JS-to-Python null conversion at the new slice
  boundary. Slice identity now crosses as a validated JSON primitive and is
  decoded by Python, preserving true `None` / integer semantics.
- Saved reports are evidence of included content, not proof of producer identity.
  Hash checks bind reports to file bytes, not to a trusted author.

## Qualification boundary

The user reported basic loading/use working on an iPad in the ChatGPT in-app
browser. Record this as **USER_REPORTED_PASS: basic iPad loading/use**. It is not a
physical Safari-app certification. Physical Apple Pencil, offline reload and new
Unicorn stepping on the user's device remain **NOT_RUN**. Automated native-Python,
actual WASM and Chromium/WebKit coverage is recorded separately in the Phase 2
qualification artifact when complete. The Phase 1 record is historical and stays
under its original source pins.

See ../DISTRIBUTION-LICENSE.md for GPL combined-distribution terms, retained MIT
notices, and the included corresponding-source package. Prebuilt upstream WASM is
pinned and executed in tests; an independent C-to-WASM rebuild is **NOT_RUN**.
