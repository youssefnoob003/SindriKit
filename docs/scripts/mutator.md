# Mutation Engine (`SND_MORPH`)

The SindriKit Mutation Engine is a pre-build pipeline that introduces structural and instruction-level polymorphism into the compiled binary. When enabled, it dynamically alters the C source code, assembly stubs, and internal data structures before they are compiled, generating a unique binary signature for every build without altering the semantic behavior of the framework.

To enable the mutator, add the `morph` keyword to `build.bat`:

```bat
build.bat morph
```

Equivalent raw CMake:

```bash
cmake -B build -A x64 -DSND_MORPH=ON
```

## How it works

When `SND_MORPH=ON` is provided, CMake intercepts the build process and executes `scripts/mutator/morph.py`. This orchestrator creates a temporary `morphed/` directory inside your build folder, copies the source tree into it, and sequentially applies the mutation passes before compilation begins. For reproducible runs, pass `--seed <int>` directly to `morph.py`.

The compilation targets (like `sindri_engine`) are then transparently redirected to compile from the `morphed/` directory instead of the root directory.

## Mutation Passes

### 1. C Source Mutator (`junk_c.py`)
This pass injects volatile-backed opaque predicates directly into the execution flow of C functions (skipping `crt_manifest.c` so CRT intrinsic replacements remain pure volatile byte loops).

**Features:**
- **Opaque Predicates:** Generates logic blocks using `volatile` variables and random entropy that evaluate to predictable outcomes but appear highly dynamic to static analysis.
- **Multiple Shapes:** Cycles through various logical structures (simple `if`, opaque `while`, dummy `switch`, `do-while`) to break basic structural signatures.
- **Control Flow & Preprocessor Awareness:** Strips `/* ... */` / `//` comments and string literals, tracks `\` preprocessor continuations and `#if`/`#ifdef`/`#ifndef` nesting depth, avoids injecting inside `switch` blocks before `case`/`default`, and skips statements containing `return`, `break`, `continue`, or `goto` to prevent `C4702` unreachable-code errors.
- **Dead Function Generation & Call Graph Splitting:** Generates `static` helper functions using unsigned arithmetic (no signed-shift UB) and emits only the helpers actually referenced by injected top-level predicates, preventing MSVC `/W4 /WX` `C4505` unreferenced-function errors across both x86 and x64 builds.

### 2. Assembly Mutator (`masm_mutate.py`)
This pass adds instruction-level polymorphism to the hand-written MASM stubs (e.g., FFI, Syscall Invokers).

**Features:**
- **Functional NOPs:** Injects single-byte or multi-byte `nop` equivalents (e.g., `xchg eax, eax`, `xchg rax, rax`) randomly between instructions.
- **Junk Math:** Injects non-flag-modifying neutral operations (`lea reg, [reg]`, `lea reg, [reg + 0]`, `lea reg, [reg*1]`, `mov reg, reg`) into the instruction stream.
- **Architecture Awareness:** Dynamically identifies whether the target file is x86 or x64 from the filename. It injects 32-bit registers (`eax`, `edx`) for x86 files and 64-bit registers (`rax`, `r8`, `r9`) for x64 files.
- **ABI & SEH Safety:** Skips `; SND_NO_MUTATE_START` .. `; SND_NO_MUTATE_END` regions (used around Heaven's Gate's `db` long-mode sequence in `heavens_gate_x86.asm`), skips Win64 `PROC FRAME` prologues until `.ENDPROLOG`, skips directives/data/control-flow instructions (`db`/`dw`/`dd`/`dq`, `syscall`, `retf`, `int`, jumps), and avoids injecting after `test`/`cmp`.

### 3. Structural Polymorphism (`struct_shuffle.py`)
This pass scrambles the memory layout of internal framework structures. By changing the offsets of variables dynamically, static signature scans mapping specific struct layouts will fail.

**Features:**
- **Opt-in Macros:** Structs are flagged for shuffling by wrapping them in `SND_SHUFFLE_START` and `SND_SHUFFLE_END` macros (defined in `include/sindri/common/macros.h`). These evaluate to nothing during compilation but act as sentinels for the Python parser.
- **Nested Block & Comment Safety:** Tracks C brace depth so nested structs and unions are shuffled as atomic blocks, and preserves trailing comments at the end of the struct body.

## Related documentation

- [Config: CMake build system](../getting_started/README.md)
- [Technique: Syscall Invocation](../primitives/syscalls/README.md)
