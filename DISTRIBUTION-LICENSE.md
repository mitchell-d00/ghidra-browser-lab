# Distribution terms and corresponding source

The original Browser Lab application code remains available under the MIT license
in LICENSE. Keep those copyright and permission notices. Third-party components
retain their own licenses; a root MIT license does not relicense their code.

The emulator-enabled combined work is distributed subject to GPL version 2,
including the pinned GPL-2.0 Unicorn.js / Unicorn components. See
browser/licenses/Unicorn-GPL-2.0.txt and the retained upstream copyright, LGPL and
QEMU/GLib notices in browser/licenses. Modifying or redistributing a combined
build requires satisfying those applicable terms, including corresponding source.
There is no loss of Unicorn instruction capability merely to preserve an
MIT-only bundle.

The same exact source archives are committed in vendor/unicorn/ beside the
application source, so a Git checkout containing the emulator-enabled HTML also
provides these corresponding sources.

The full offline ZIP includes Ghidra_Browser_Lab_Source.zip. The same source ZIP
is also offered beside the HTML and offline ZIP on GitHub Pages. It contains:

- Application source, build and installation scripts, tests and notices.
- Exact Unicorn.js wrapper source at
  560284c59c11c8d6c94d537f4354339f069ddcdf, including its patches,
  generated-binding templates, build.py and tracked externals.
- Exact Unicorn engine source at
  8028ec436f2d9376525352dd38ed9ed6b9f6be10, to populate the wrapper's
  unicorn subdirectory (the git submodule is a separate source archive).
- SOURCE_MANIFEST.json with archive and individual source SHA-256 hashes.

To rebuild the upstream emulator, extract both vendor/unicorn source archives, place the
engine source as the wrapper's unicorn directory, install Emscripten, CMake,
Python and a C/C++ build toolchain, and follow the wrapper README / build.py.
The pinned published variants used here are unicorn_x86.js and
unicorn_aarch64.js from @alexaltea/unicorn-js 2.1.4. They are unmodified;
our bounded policy wrapper is unicorn-analysis.js. We have tested the published
WASM, not independently reproduced its compiler output byte for byte. Upstream
package metadata does not pin its Emscripten compiler release. These provenance
limits are retained rather than claiming a reproducible compiler build.

To build Browser Lab: install Python 3.12+, Node 24, run npm ci, then
python3 tools/build_python_runtime.py, python3 tools/build_standalone.py,
python3 tools/build_distribution.py. The runtime builder verifies all pinned
input digests before bundling. See README.md for tests. Pyodide/CPython and
Capstone retain their separate compatible licenses and source references in
browser/licenses and docs; the Python runtime is an independently packaged
worker runtime, not part of the Unicorn native library. Their upstream source
locations and exact revisions remain in the build scripts / pinned notices.

When passing a full offline build to someone else, include the entire ZIP,
including its source ZIP and notices. Do not distribute a bare emulator-enabled
HTML as if everything inside it were MIT-only. No warranty is provided.
