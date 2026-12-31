# Three-stage workbench sprint — 0.11 release / API 1.3

Status: merged and deployed in [PR #11](https://github.com/mitchell-d00/ghidra-browser-lab/pull/11), merge `237b59304d10e5836f27ab079770d717fbaa8fa8`. Parent: `542480082f72d64e9029a780aa5d1e50c260e10c` (0.10). Start with [CURRENT.md](CURRENT.md); [sprint-publication.json](sprint-publication.json) records shipping identity. The original `sprint-qualification.json` remains the local pre-publication receipt, with `sprint-ink-repair.json` qualifying the subsequent repair. Neither historical receipt is rewritten.
This is an increment over the existing browser decoder, Pyodide, Capstone and
optional native Ghidra bridge. It does not replace Ghidra or claim a full debugger,
full Python interpreter surface or whole-program decompiler.

## 1. Bounded guest execution improvements

The selected executable fragment remains limited to 65,536 bytes, 500 steps per
request, 10,000 per session and a 1.5-second batch wall budget. OS/trap/privileged
instructions remain blocked. There are no host files, sockets, subprocesses,
syscalls, native project writes or automatic relocation/dynamic linking.

### Optional PE/ELF non-executable data

Explicitly choose `mapped-data` at initialization. The real Python format parser
supplies PE sections or ELF PT_LOAD segments. Non-executable data is mapped at its
declared address with read-only/read-write permissions; file bytes are copied and
BSS/padding is zero-filled. Limits: eight additional mappings and 1 MiB total
page-rounded data. Overlap with code, stack, scratch or another mapping; invalid
file spans/addresses; unsupported format; and over-budget regions refuse the
initialization. This is a bounded data loader for a selected code fragment, not
an OS process loader. Mach-O slice/encryption restrictions remain.

### Explicit synthetic call summaries

Hook declarations are `{address, kind, abi}`. Kinds: `memcpy`, `memset`, `strlen`.
ABIs: `cdecl32`, `sysv64`, `win64`, `aapcs64`, matched to the selected architecture.
At most eight targets. Nothing is inferred from import names or enabled by default.
Targets may be direct CALL/BL, a simple call-register target, or a qualified x86-64
RIP-relative / x86 absolute mapped IAT pointer. Complex addressing is not resolved.
Hooks cannot target non-code mapped memory. Without a matching explicit target,
the native runner retains its normal bounds/fault behavior.

A matched summary checks arguments against guest mappings, permits writes only to
RW guest memory, caps a call at 4,096 bytes and a session at 65,536 modeled bytes.
Overlapping `memcpy` is refused. `strlen` needs a terminator inside its bound.
These are deliberately simplified models: they preserve unspecified registers and
flags, summarize call+return as one step and do not simulate every ABI/library
side effect. ARM64's link register is updated. They are not authentic libc/Windows
code, actual OS imports, taint analysis or proof that a target really implements
the declared function.

Each trace step says `native-unicorn` or `synthetic-hook`. Hook rows retain kind,
ABI, target, resolution and byte count. Register deltas and up to four explicitly
watched 1–32-byte guest ranges show before/after changes. At most 512 completed
steps are retained. A small stack-window ASCII scan reports candidates, capped at
16 strings of 80 characters. It is not proof of general stack-string recovery.

### Initialization and fault containment

All newly mapped memory is explicitly zeroed before load, and initial registers
are explicit (general registers zero, defined stack/PC, x86 EFLAGS 2). An actual
repeat-instance x86 WASM baseline replay retained `PINEABCD` from the previous
scratch mapping; the repaired adapter returns zeros. The baseline source and
paired replay remain beside the repair. This is a measured property of the pinned
WASM path, not a universal claim about native Unicorn.

An ordinary guest fault remains a stopped `fault`. A `WebAssembly.RuntimeError`
is `engine-fault`: only the last known pre-instruction state is reported, the
faulted step is not counted, the session is invalidated and the instance is marked
for discard across architecture changes. Reads/writes cannot continue through
that session. A fresh initialization obtains a fresh instance; unsafe C teardown
is not attempted on a trapped heap. Tests include native failure observations and
an explicitly labeled injected-trap control. This is containment, not a guarantee
that an arbitrary emulator binary has no defects.

## 2. Restricted Python analysis and reusable passes

The UI runs a restricted Python dialect in its **own Pyodide worker**, separate
from the guest/analysis worker. The shipped `analysis_scripts.py` interprets a
validated AST; it never calls Python `eval`/`exec` on supplied source. No imports,
attributes, classes/functions, while loops, comprehensions, exceptions, arbitrary
builtins, FFI, filesystem or network access are part of the dialect. This is not a
claim that unrestricted CPython is a safe sandbox.

Supported: simple assignments/augmented assignments, bounded `for` sequences,
`if`, primitive/list/dictionary expressions, subscripts/slices, bounded numeric
and bitwise operators, boolean/comparison operations and documented helper calls.
No state or script executes automatically during import, restore or pass selection.

Limits: 4,096 source characters, a selected input slice of 1–65,536 bytes, 2,048 AST
nodes, 20,000 budgeted steps, 1.5 seconds of interpreted work, 1,024 loop/list items,
8 levels of values, 8 KiB per value, 64 emits and 32 KiB of emitted JSON. The client
stops an over-time script worker; the guest worker is separate. Helper work is
charged as well. Intermediate integers are bounded to -2^64 through 2^64-1;
shifts are 0–63 and string/list repetition/power are unsupported.

Helpers:

| Helper | Meaning |
| --- | --- |
| `size` | Byte count of this selected slice, not whole file |
| `u8(i)`, `u16le/be(i)`, `u32le/be(i)`, `u64le/be(i)` | Exact unsigned reads inside the slice |
| `ascii(i,n)` | At most 256 bytes, printable ASCII or dot |
| `find("41 ?? 43")` | First 64 byte-pattern hits; hex/?? only, work budget applies |
| `strings()` | First 64 ASCII candidates, text capped at 128 with truncation flag |
| `entropy()` | Descriptive entropy of this slice; no maliciousness/encryption verdict |
| `range`, `len`, `sum`, `min`, `max`, `abs`, `hex`, `int` | Bounded forms; min/max take one sequence; int text ≤24 characters |
| `emit(label,value)` | Retain unverified data output; no annotation/patch/host effects |

All helper offsets are relative to the selected slice. The result also stores its
file offset/length, whole-input SHA, slice SHA, script/source SHA and work count.
Integers outside JavaScript's safe range are transported exactly as
`{"integer":"18446744073709551615","encoding":"decimal"}` rather than rounded
JSON numbers. `hex(u64le(i))` is also an exact string. This applies recursively to
nested emitted values.

Example:

```python
emit("header", ascii(0, 4))
total = 0
for i in range(4):
    total += u8(i)
emit("sum", total)
emit("pattern hits (capped)", find("41 ?? 43"))
```

Analysis passes are JSON data:

```json
{"schema":"browser-lab-analysis-pass-v1","name":"HeaderProbe","description":"Read four bytes","length":16,"script":"emit(\"header\", ascii(0, 4))"}
```

At most 16 passes; explicit save/import/export/select/run. This extension format
registers reusable restricted passes, not arbitrary JavaScript plugins or views.
The last 20 failed/cancelled attempts retain source, byte-range/input hash, error,
time and unverified route label. Failures never replace the last successful output
with a false success. A retained intermediate-input hash does not mean that all
prior intermediate bytes are included in the current archive; that absence is
stated on the record.

## 3. Local analysis polish

Manual structures: at most 32 definitions, 32 nonoverlapping fields each, declared
little/big endian and total size 1–4,096 bytes. Primitive types: u/i8/16/32/64,
f32/f64, ASCII and raw bytes; count 1–256 subject to total size. No recursive or
inferred layout/type recovery. Sixty-four file-offset bindings are permitted.
64-bit integer field values are exact decimal strings. Nonfinite float encodings
are displayed as explicit strings.

The UI renders field values and follow-to-byte buttons. Instruction rows show
separate **user type** hints for local offsets or mapped reference targets. The
Capstone report and IR are not rewritten to pretend that a manual type is inferred
or verified. Definitions/labels have unverified local origin; no Ghidra type write
endpoint is introduced.

Constant search matches numeric tokens in retained Capstone operands. It includes
immediates, displacements and scale literals and is labeled a rendered-operand
candidate, not constant/data-flow proof. Reference queries additionally accept a
file-offset range, preserving ambiguous and unresolved status from the existing
static index. These are bounded views over retained evidence.

Patch comparison: original/current byte windows of 1–256 bytes, independently
decoded with actual Capstone at the current explicit architecture/mapping. At most
64 instructions per stream; undecoded/tail boundaries are not filled in. Changed
bytes mark intersecting instructions. Displayed rows are not asserted semantic
correspondences, especially when a patch changes instruction lengths. Original
and current SHA/range/source pins travel with the result. A byte edit invalidates
current script/diff/engine results; manual declarations remain explicit and their
values are read from current bytes.

## API 1.3 additions

Existing commands and bounds remain (32 MiB local input, 8 MiB native bridge,
128 MiB container). `commands()` lists the added methods. New examples:

```js
await GhidraLab.emulate({action:'initialize', length:16,
  loaderMode:'mapped-data',
  hooks:[{address:'0x500000', kind:'memcpy', abi:'sysv64'}],
  watches:[{address:'0x71000000', length:8}]});
await GhidraLab.runScript({offset:0,length:16,source:'emit("word", u32le(0))'});
await GhidraLab.scriptPasses({action:'save',pass:{schema:'browser-lab-analysis-pass-v1',name:'Word',description:'Read one word',length:16,script:'emit("word", u32le(0))'}});
await GhidraLab.structures({action:'define',definition:{name:'Header',endian:'little',size:8,fields:[{name:'magic',type:'bytes',offset:0,count:4},{name:'count',type:'u32',offset:4}]}});
await GhidraLab.structures({action:'bind',name:'Header',offset:32,label:'Manual header'});
await GhidraLab.inspectStructure({name:'Header',offset:32});
await GhidraLab.patchDiff({offset:0,length:16});
await GhidraLab.searchConstants({value:'0x7',limit:20});
await GhidraLab.getReferences({offset:32,length:8,direction:'to',limit:20});
await GhidraLab.guestTrace({limit:20});
```

Use a real PE/ELF mapping for the loader example. Script/patch/type operations need
in-file ranges; examples do not manufacture those bytes. Always check `ok`.
`report` also accepts `script`, `diff`, `script-failures`. Structure actions are
`list`, `define`, `bind`, `unbind`, `remove`. Pass actions are `list`, `save`,
`remove`. `guestTrace` and `searchConstants` use the existing session/evidence-bound
query cursors; trace pages cap at 20, constant pages at 50. Changing the underlying
objects invalidates continuation. No HTTP/MCP/WebSocket or host-apply endpoint.

## Portable evidence and qualification

Rich sprint investigations use **v3**, the same fixed five members, with a
16 KiB manifest and up to six included analysis reports. The current reader still
accepts v1/v2 with their original manifest/pass bounds. Ordinary investigations
without sprint objects can remain v2. Older readers reject v3; use the current
reader to preserve all objects. Scripts, failed attempts, definitions/bindings,
passes, patch decodes, loader/hook/watch settings and completed traces are kept in
workspace JSON and a hash-checked literal review. Source/slice/current/original
pins are checked where applicable. Outputs remain unverified; content hashes do
not authenticate an author or prove semantics. Import never executes/resumes.

Run `npm test`, the existing native engine suites, `npm run test:guest-sprint`,
and `npm run test:sprint` (`BROWSER=webkit` for the second browser). Retained
qualification identifies which commands ran and their exact scope. Fresh native
Ghidra and physical qualification of this sprint remain NOT_RUN. The owner's
“Pen works iPad works” observation remains credited to that user, with the tested
revision unspecified. No new physical success is inferred from headless browsers.

### Publication check: ink/type layout repair

The first PR validation of `d024340315aaec906779baae4de795f557f3319c`
exposed a real rendering race that local checks had missed: the sibling push run
passed, but PR run 53031578556 measured a pen path at y=193.1875 when its
address-keyed instruction anchor required y=205.28125. Manual type hints were
added after the ink redraw. A later ResizeObserver callback could hide the stale
geometry, and fixed-height hosts need not resize when their rows reflow.

The repair refreshes ink synchronously after the type-hint mutations. The
regression now selects and measures within one browser task, before a later
resize callback can mask the problem. The tightened test reproduces the same
failure on the pre-repair app. Retained CI/local stops and repaired browser
receipts are in `sprint-evidence/ci-ink-*`; `sprint-ink-repair.json` records the
follow-up source identity and qualification. The original sprint receipt remains
the historical pre-publication record, rather than being rewritten as a pass
for this later revision. Direct physical qualification remains NOT_RUN.
