# Changelog

All notable technique additions, strategy improvements, and core architecture updates to SindriKit will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project attempts to adhere to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

---

## [2.6.2] - 2026-12-31

Patch release fixing 32-bit x86 CRT-less PoC linking.

### Fixed
- **x86 CRT-Less 64-bit Arithmetic:** Replaced 64-bit `*` and `/` in `poc_parse_unsigned` (`pocs/src/runtime.c`) with an add/sub/compare overflow-checked multiply-add helper (`poc_u64_mul_add_checked`), eliminating unresolved `__allmul` and `__aulldiv` CRT helper references on Win32 `/NODEFAULTLIB` builds.

---

## [2.6.1] - 2026-12-31

Patch release fixing CRT-less `memmove` compilation on newer MSVC toolsets.

### Fixed
- **CRT-Less `memmove` Intrinsic Guard:** Added a forward declaration and `#pragma function(memmove)` (with `C4163` suppressed for older MSVC toolsets) in `src/common/crt_manifest.c`, resolving `C2169: 'memmove': intrinsic function, cannot be defined` on MSVC 18 / VS 2026 CRT-less builds.

---

## [2.6.0] - 2026-12-30

Twelfth minor release. Introduces full x64 `.pdata`-verified synthetic call-stack spoofing for indirect syscalls alongside a repository-wide hardening pass across parsers, PE/COFF loaders, OS primitives, injection state machines, mutator passes, CI, and tests.

### Breaking Changes
- **Stricter Injection & Staging Contracts:** `snd_inj_prepare_pe` and `snd_inj_prepare_coff` now reject pre-initialized loader contexts (`stage != UNINITIALIZED`), validate `target_mode` via `switch`, and automatically free temporary local loader staging (`snd_ldr_{pe,coff}_free_mapped_image`) on return; `snd_inj_alloc_remote` reports `SND_STATUS_CORRUPTED_STAGE` on zero-sized payloads; `snd_inj_write_payload` rejects payloads exceeding `remote_size`; `snd_inj_hijack_prepare_frame` rejects `live->sp == 0` on x86; `snd_inj_open_target` and `snd_inj_create_suspended_target` enforce cross-architecture WOW64 compatibility when `proc_api->is_wow64` is populated.
- **Stricter Memory, PE & COFF Validation:** `win_protect`/`nt_protect` reject `NULL` addresses or zero sizes via `SND_CHECK_NULL`; `snd_pe_enumerate_exports` skips forwarder RVAs and fails on missing name/ordinal tables when `NumberOfNames > 0`; PE `copy_sections` rejects `PointerToRawData == 0 && SizeOfRawData > 0` on non-BSS sections; `snd_ldr_pe_prepare_image` and `snd_ldr_coff_load` enforce `UNINITIALIZED` entry state; `snd_ldr_coff_resolve_entry_offset` requires `>= SECTIONS_MAPPED` and executable section characteristics; `SND_FFI_MAX_ARGS` caps FFI calls at 256 arguments.
- **Updated Spoof Minimum Frame Size:** Raised `SND_SPOOF_FRAME_MIN_SIZE` from `120` to `128` bytes (16-byte aligned).
- **Removed Dead Win32 Prototypes & `PUBLIC /Zc:preprocessor`:** Trimmed 10 unused prototypes from `sindri/internal/win32/api.h` and removed `PUBLIC /Zc:preprocessor` from `CMakeLists.txt` (replaced with standard-compliant variadic macro indirection in `sindri/status/core.h`).

### Major Additions
- **x64 Full Synthetic Call-Stack Spoofing:** Added a pure C99, CRT-less Win64 `.pdata` / `UNWIND_INFO` parser (`sindri/parsers/pe/unwind.h`, `src/parsers/pe/unwind.c`) supporting `Version 1/2`, `UWOP_EPILOG`, `UNW_FLAG_CHAININFO`, and bit-0 indirect `RUNTIME_FUNCTION` entries; upgraded `snd_syscall_find_spoof_scan` and `spoofed_x64.asm` to synthesize 3- to 4-frame unwind-valid call stacks (`JMP [rbx|rsi|rdi]` fixup frame → optional `.pdata`/IAT-verified post-`CALL` caller → `BaseThreadInitThunk` → `RtlUserThreadStart` → `0x0`) with per-call entropy rotation and `&Fixup` stored above the `0x0` terminator.
- **Optional Primitive Capabilities & Hash Support:** Added optional `.unmap` (`NtUnmapViewOfSection`) on `snd_mapping_api_t` (and switched NT/sys `NtMapViewOfSection` to `ViewUnmap = 2`), optional `.is_wow64` (`NtQueryInformationProcess`) on `snd_process_api_t`, and full `get_proc_address_hash` / `get_module_base_hash` support on `snd_mod_win`.
- **Atomic Clean-NTDLL Snapshots & Zero-Copy COFF Symbols:** Added `snd_ntdll_snapshot_clean` and `snd_ntdll_clear_clean` (`sindri/parsers/env/ntdll.h`), and zero-copy `snd_coff_get_symbol_name_view` (`sindri/parsers/coff/symbols.h`) eliminating 4 KB stack buffers.
- **Injection APC Stage & Compile-Time ABI Checks:** Added `SND_INJ_STAGE_APC_QUEUED` to `snd_inj_stage_t` and compile-time `offsetof`/`sizeof` assertions in `src/primitives/execution/syscalls/pipeline.c` for `snd_spoof_frame_t`, `snd_spoof_chain_t`, and `snd_syscall_args_t`.
- **Expanded CI & Unwind Unit Tests:** Added `tests/unit/test_spoof.c` (including live `RtlLookupFunctionEntry` + `RtlVirtualUnwind` synthetic stack round-trip verification) and expanded `.github/workflows/build.yml` across `(x64, Win32) × (silent, crtless, morph-fnv1a)`.

### Fixed
- **Syscalls, Spoofing & Execution Engines:** Enabled syscall entry caching alongside `spoof_finder` (re-rotating spoof frames on cache hits), migrated `scan.c`/`sort.c` to atomic `snd_ntdll_snapshot_clean` with monotonic generation checks and underflow/hook guards, tightened x86 gadget transition checks in `gadget.c`, clamped x86 `RET` scanning to the containing executable section (`dwSpoofFrameSize = 0`), validated `FF 15` IAT targets and epilogue tail margins in `spoof.c`, zero-terminated `LegacySingleFrame` unwind in `spoofed_x64.asm`, and cleared upper 32 bits of `RSP`/`RBP` after entering 64-bit mode in `heavens_gate_x86.asm`.
- **Parsers & Loaders:** Fixed PEB `const` pointer typedef and NULL-link/DllBase checks, unaligned `DWORD` reads in `coff/parser.c`, `SizeOfOptionalHeader` and `PointerToRawData == 0` handling in `pe/utils.c`, 32-bit multiply overflow in `pe/imports.c`, iterative forwarder resolution and `#ordinal` bounds in `pe/exports.c`, odd-size/bounds checks in `pe/relocations.c`, BSS zero-fill / `run_length` overflow / TLS detach cleanup in `loaders/pe/{engine,chain}.c`, and target `iat_ptr_size` / explicit `iat_size`/`tramp_size`/`bss_size` bounds in `loaders/coff/engine.c`.
- **Primitives & Injection:** Unified `win` file/memory buffers onto `snd_mem_win`, normalized `SND_MEM_RELEASE` size `0` across all backends, prioritized `NtReadFile` failures before `NtClose`, handled unnormalized parent `RTL_USER_PROCESS_PARAMETERS` and freed `process_params` on syscall failure in `process/sys.c`, made `win_close_thread`/`win_mapping_close` idempotent, and added non-destructive `UNINITIALIZED` stage guards across `classic`, `apc`, and `hijack` chains.
- **Mutator, Scripts, Build, PoCs & Tests:** Wrapped x64 ASM epilogues (`ffi_x64.asm`, `direct_x64.asm`, `indirect_x64.asm`) in `SND_NO_MUTATE`, fixed `/* ... */` Doxygen comment handling in `struct_shuffle.py`, tightened C block/braceless-`else` heuristics in `junk_c.py`, copied `CMakeLists.txt` in `morph.py`, validated `RANDOMIZE` in `generate_hashes.py`, guarded `SND_CRTLESS AND SND_ENABLE_ASAN` in `CMakeLists.txt`, gated `cmd_hg.c` to x86, fixed CRTLESS integer overflow saturation in `pocs/src/runtime.c`, fixed `snd_dump_hex` buffering, and eliminated the Windows marker-file `PermissionError` race in `tests/injection/test_runner.py` and marker payloads.

---

## [2.5.0] - 2026-12-24

Eleventh minor release. Comprehensive architectural audit and hardening release fixing x64 ASM unwind/ABI bugs, adding spinlock-synchronized syscall/NTDLL cache invalidation, separating COFF host metadata from remote payloads, hardening PE/COFF parsers and injection pipelines, fixing `SND_MORPH` mutator safety, consolidating the unified PoC inject command, and adding CI status-code drift checks.

### Breaking Changes
- **Removed Duplicate Status Codes & Dead Stage:** Dropped `SND_STATUS_RELOCATION_TYPE_INVALID` (use `SND_STATUS_PE_RELOCATION_TYPE_UNSUPPORTED`), `SND_STATUS_RELOCATION_UNKNOWN_TYPE` (use `SND_STATUS_COFF_RELOCATION_TYPE_UNSUPPORTED`), and unused `SND_COFF_STAGE_MEM_ALLOCATED`.
- **Changed `SND_SYSCALL_SPOOF_FINDER_DEFAULT`:** Under `SND_USE_DEFAULTS`, `SND_SYSCALL_SPOOF_FINDER_DEFAULT` now defaults to `NULL`; opt in explicitly via `snd_syscall_set_spoof_finder(snd_syscall_find_spoof_scan)`.
- **Stricter PE/COFF & Injection Contracts:** `snd_pe_parse` rejects mismatched `FileHeader.Machine`, undersized `SizeOfOptionalHeader`, and truncated section tables (`SND_STATUS_PE_MACHINE_UNSUPPORTED`, `SND_STATUS_PE_SECTION_TABLE_TRUNCATED`) instead of silently clamping; `snd_ldr_pe_execute_image` and `snd_ldr_coff_execute_image` enforce exact stage equality (`SND_STAGE_READY_FOR_EXECUTION` / `SND_COFF_STAGE_READY_FOR_EXECUTION`); `snd_inj_open_target` rejects `target_pid == 0`; `snd_inj_hijack_prepare_frame` reserves 32-byte Win64 shadow space (`live->sp >= 48`); `snd_atou32_bounded` rejects trailing non-digits.
- **Public Header Separation:** Removed `<sindri/internal/windows/context.h>` from public `sindri/injection/hijack/engine.h` (replaced with `<sindri/primitives/thread.h>`); consumers needing native context definitions must include `<sindri/internal/windows/context.h>` directly.
- **COFF Host Metadata Split:** Added `metadata_base` to `snd_coff_target_t` so host-local `section_map` and `symbol_map` live outside `local_base` and are not copied into remote targets.
- **PoC File Consolidation:** Consolidated `pocs/src/cmd_inject_{classic,apc,hijack}.c` into `pocs/src/cmd_inject.c` (preserving exported symbols and CLI behavior).

### Major Additions
- **Thread-Safe Syscalls & Auto-Invalidation:** Added internal CRT-less spinlock (`src/common/spinlock.h`) and `snd_ntdll_get_clean_generation()` (`sindri/parsers/env/ntdll.h`) to synchronize NTDLL/pipeline/sort/spoof state and automatically flush syscall and SSN-table caches on `snd_ntdll_set_clean` and resolver/finder changes.
- **Syscall Table Capacity & Cached Spoof Pool:** Raised `SND_MAX_SYSCALLS` to `1024`, added `SND_STATUS_SYSCALL_TABLE_OVERFLOW`, added image-bounds checks plus executable-section/`NtClose` fallbacks in `gadget.c`, and added a 32-entry cached `kernel32` spoof gadget pool in `spoof.c`.
- **Shared Primitive Helpers:** Extracted `nt_common.h` headers across `src/primitives/{thread,files,mapping,process}/` while keeping `nt.c` and `sys.c` as separate translation units for linker dead-stripping.
- **PE Parser & Loader Status Codes:** Added `SND_STATUS_PE_MACHINE_UNSUPPORTED` and `SND_STATUS_PE_SECTION_TABLE_TRUNCATED` (appended to preserve existing enum values).
- **Mutator & Generator Improvements:** Added `--seed <int>` reproducibility to `scripts/mutator/morph.py`, `; SND_NO_MUTATE_START`/`END` markers (wrapping `heavens_gate_x86.asm`), `--check` mode and timestamp preservation to `scripts/generate_status_codes.py`, and `SystemRandom` seeding plus hash-collision detection to `scripts/generate_hashes.py`.
- **CI & Test Infrastructure:** Added `generate_status_codes.py --check` to `.github/workflows/tests.yml`, expanded `CRASH_CODES` for fatal Windows NTSTATUS exceptions in `tests/loaders/runner_core.py`, and enforced `expect_output` alongside `expect_reject`.

### Fixed
- **x64 Assembly & ABI:** Fixed `spoofed_x64.asm` `r12d` bounds (`96..496`) and unwind return slot (`[rsp + r12]`), added `PROC FRAME`/`.PUSHREG`/`.SETFRAME`/`.ALLOCSTACK`/`.ENDPROLOG` SEH metadata to `ffi_x64.asm`, `indirect_x64.asm` (96-byte stack alloc), and `direct_x64.asm`, and cleared `TF`/`DF` flags with 32-byte Win64 shadow space in hijack frames.
- **Core Headers & CRT-Less Safety:** Parenthesized `SND_FAILED`/`SND_SUCCEEDED`, wrapped `SND_CHECK_NULL_2..5` and `SND_InitializeObjectAttributes` in `do { ... } while (0)`, aligned `NTSTATUS`/`ACCESS_MASK` types, capped `SND_UNICODE_STRING_MAX_CHARS` to `32766`, fixed pointer-comparison UB in `string.h` and `spoof.c`, added `NULL` checks to `snd_wcsnicmp`, added `memcmp`/`memmove` to `crt_manifest.c`, added `SND_BEGIN_EXTERN_C`/`SND_END_EXTERN_C` to `win32/api.h` and `pe/section.h`, and fixed status-string typos.
- **Syscall Pipeline & Finders:** Allowed `snd_syscall_set_resolver(NULL)` to clear the chain, prevented `spoof_finder` from overwriting failed `gadget_finder` results, fixed `UWOP_EPILOG`/`UWOP_SET_FPREG`/`UWOP_PUSH_MACHFRAME` unwind parsing and x86 scan bounds in `spoof.c`, and added `(ULONG_PTR)` cast for `SND_KUSER_SHARED_DATA_SYSTEM_TIME`.
- **PE & COFF Loaders/Parsers:** Fixed `imports.c` overflow and silent `FirstThunk` failure, `relocations.c` cursor/block bounds, `exports.c` forwarder arithmetic and `snd_pe_enumerate_exports` overflow/NUL-termination checks, `utils.c` `PointerToRawData` alignment to `SND_PE_MIN_FILE_ALIGNMENT`, `loaders/pe/engine.c` `RELOCS_STRIPPED` ordering and `mod_api` NULL check, `loaders/pe/chain.c` pre-TLS arch/entry validation, `coff/relocations.c` `ABSOLUTE` and overflow-sentinel handling, `coff/utils.c` 4 KB zeroing and NUL checks, `coff/engine.c` `LNK_INFO`/`LNK_REMOVE` skipping, separate IAT/trampoline counts, explicit `.bss`/tail zeroing, `ADDR32NB`/`REL32` patch-result range checks, and unconditional `metadata_base`/`local_base` cleanup.
- **Injection Pipeline:** Made `snd_inj_cleanup` NULL/`proc_api`/post-execution safe, rejected empty target paths and zero PIDs, assigned `remote_size` only after allocation succeeds, reset PE loader stage in `prepare.c`, moved COFF entry lookup before target acquisition, and added `SND_CHECK_NULL` guards in all `*_pe`/`*_coff` chains.
- **Mutator, Build & PoCs:** Fixed `masm_mutate.py` (no-mutate markers, `PROC FRAME` prologue skip, directive/`test`/`cmp` guards, sorted walks), `junk_c.py` (`crt_manifest.c` skip, comment/`\`/`#if`/`switch` safety, unsigned arithmetic, emitting only referenced dead functions to avoid `C4505`), `struct_shuffle.py` (trailing comment preservation), `CMakeLists.txt` (removed duplicate `find_package(Python3)` and configure-time doc mutation), `build.bat` (reset `SND_BUILD_UNIT_TESTS`/`SND_MORPH` defaults), `audit_docs.py` (added `tests/README.md` and `scripts/README.md`, stopped scanning `build*/`), `pocs/src/backend.c` (clear gadget finder for `INVOKE_DIRECT`), `pocs/src/cmd_hg.c` (reject unknown args, W^X memory transition), `pocs/src/runtime.c`/`main.c` (`NULL` guards), and `cmd_inject.c` (strict `-p <pid>` validation).

---

## [2.4.0] - 2026-11-27

Tenth minor release. Introduces per-section remote memory protections for injected PE and COFF payloads, unifies local/remote protection planning, tightens loader/injection validation, removes dead code and unused API hashes, and fixes x86 SAFESEH builds.

### Breaking Changes
- Removed unused status codes (`SND_STATUS_THREAD_EXIT_FAILED`, `SND_STATUS_SECTION_OFFSET_OVERFLOW`, `SND_STATUS_SYMBOL_RESOLUTION_FAILED`, `SND_STATUS_STRING_TABLE_OVERFLOW`, `SND_STATUS_COFF_RELOCATION_PATCH_OUT_OF_RANGE`) and unused internal types/macros/hashes (`SND_NtOpenThread_t`, `SND_PROCESS_CREATE_FLAGS_SUSPENDED`, `SND_ULARGE_INTEGER`, duplicate `SND_IMAGE_ORDINAL*` macros, and 12 unused `ntdll.dll`/`kernel32.dll` hashes in `config/hashes.ini`).
- `snd_inj_prepare_pe` now rejects missing or out-of-image `AddressOfEntryPoint` values (`SND_STATUS_IMAGE_ENTRY_POINT_MISSING`), and `snd_inj_prepare_coff` enforces upfront architecture compatibility (`SND_IS_ARCH_COMPATIBLE`) and bounds-checked entry-symbol resolution (`snd_ldr_coff_resolve_entry_offset`).
- `snd_ldr_coff_execute_image` now requires `SND_COFF_STAGE_READY_FOR_EXECUTION` and rejects remotely relocated images (`local_base != execution_base`) with `SND_STATUS_COFF_LOADER_LOCAL_EXECUTION_BLOCKED`.

### Major Additions
- **Remote Per-Section Protections:** Added `snd_inj_protect_plan_cb` and `snd_inj_set_protections_with_plan` (`sindri/injection/common/staging.h`), replacing flat `PAGE_EXECUTE_READ` remote protections for injected PE and COFF payloads across `classic`, `apc`, and `hijack` paths.
- **Shared Protection Planning:** Added `snd_memory_protect_region_cb` (`sindri/primitives/memory.h`), `snd_image_characteristics_to_protect` (`sindri/internal/windows/image.h`), `snd_ldr_pe_for_each_protection_region`, and `snd_ldr_coff_for_each_protection_region` so local loaders and remote injection share one section-protection implementation.
- **COFF Loader Hardening:** Added `SND_STATUS_COFF_LOADER_NO_SECTIONS`, `SND_STATUS_COFF_LOADER_SECTION_TRUNCATED`, `SND_STATUS_COFF_LOADER_LOCAL_EXECUTION_BLOCKED`, and `SND_STATUS_COFF_LOADER_ENTRY_POINT_INVALID`; local COFF staging now allocates `SND_PAGE_READWRITE` before finalizing protections.
- **Tests:** Added mutable `.data`/`.bss` and COFF common `bss_base` probes to `test_inject_marker_dll` and `test_inject_marker_bof`, plus `test_page_protection_flags` and 6 injection/COFF guard unit tests.

### Fixed
- **x86 MSVC Build:** Enabled `/safeseh` on x86 MASM objects in `CMakeLists.txt` (fixing `LNK2026`/`LNK1281` on `snd_unit_tests.exe` and `unified.exe`), removed duplicate `WINUSERAPI` in `test_coff_user32.c` (`C4141`), and suppressed expected `LNK4086` on `test_inject_marker_x86.dll`.
- **Correctness & Cleanup:** Fixed truncated raw COFF section handling (preserving zero-filled `.bss`), clamped PE protection runs to `virtual_size`, extracted shared `snd_nt_build_dos_path_a`/`snd_nt_build_dos_path_w` helpers, and fixed `"Unkown error code"` in `src/status/generic.c`.

---

## [2.3.1] - 2026-09-20

Patch release fixing x64 thread-hijack stack-frame alignment.

### Fixed
- **x64 Thread Hijacking:** Aligns the live stack pointer downward before
  placing the synthetic return slot, preserving the required entry ABI for
  non-aligned stacks.
- **Hijack Unit Test:** Covers non-aligned x64 stack pointers and verifies the
  corrected frame address.

---

## [2.3.0] - 2026-09-20

Ninth major release. Injection now uses shared target/staging engines, with
expanded thread-hijacking support and best-effort remote cleanup.

### Breaking Changes
- Reorganized injection headers under `sindri/injection/common/`.
- Consolidated target/staging APIs under shared `snd_inj_*` operations.
- Hijack chains now use `snd_inj_ctx_t.return_policy` instead of a raw
  return-thunk parameter.

### Major Additions
- x86 stack-based hijack entry frames alongside x64 register-based frames.
- `SND_INJ_RETURN_NONE` and `SND_INJ_RETURN_GRACEFUL` return policies.
- Optional `free_remote` and `terminate_process` process capabilities.
- Expanded unit and integration coverage for classic, APC, and hijack paths.

### Fixed
- Failed pre-execution operations now attempt remote-memory cleanup when
  supported by the backend.
- Cleanup correctly handles suspended-thread handles, target ownership, and
  temporary PE/COFF payload metadata.
- Integration teardown waits for marker files and terminates target children.

---

## [2.2.1] - 2026-09-19

Patch release fixing a Python runner regression that broke the integration runner self-tests in CI.

### Fixed
- **Integration Self-Tests**: Fixed a tuple unpacking mismatch in `selftest_common.py` caused by `evaluate_test` returning an extra field for custom pass messages, which crashed the `tests.yml` CI workflow.

## [2.2.0] - 2026-09-19

Eighth major release. The framework introduces Thread Hijacking injection, deep parser unit testing, robust Python runner core architecture, and a new injection engine test suite.

### Major Additions
- **Thread Hijacking Engine (`snd_inj_hijack_*`)**: A new injection technique that spawns a suspended target process, allocates memory, writes the payload, paints a fresh entry frame over the main thread's native context using `set_context`, and resumes it. Supports PE, COFF, and Shellcode payloads.
- **Thread & Process APIs (`snd_thread_api_t`, `snd_process_api_t`)**: Expanded with `get_context` and `set_context` to safely marshal the portable `SND_THREAD_REGISTERS` structure to and from a thread's native OS context. Expanded the process API with `create_thread` for remote thread spawning.
- **Parser Unit Tests**: Added a comprehensive suite of unit tests for the PE and COFF parsers (`test_pe_parser.c`, `test_coff_symbols.c`, etc.), complete with synthetic in-memory image builders (`pe_builder.c`, `coff_builder.c`).
- **Python Test Runner Core & Injection Suite**: Refactored the integration test scripts to use a shared `runner_core.py` and `selftest_common.py` architecture. Added a dedicated injection engine test suite (`tests/injection/test_runner.py`).
- **Unified PoC Integration**: Added `inject hijack` to the `unified` PoC, enabling seamless testing of the new injection technique from the command line.
- **Internal Windows Types**: Added `sindri/internal/windows/context.h` to host strict 1:1 Windows SDK mirrors for thread contexts completely devoid of public API projections, ensuring pristine separation of concerns.

### Fixed
- **Testing Macros**: Fixed `C4033` (function must return a value) warnings in the unit test framework (`test_framework.h`, `test_coff_symbols.c`) by implementing a robust `setjmp`/`longjmp` exit path in place of implicit `return`.
- **PE Relocations Parsing**: Fixed a bug in `snd_pe_get_reloc_block` where the absence of a `.reloc` directory incorrectly aborted the PE loader instead of gracefully skipping relocations.

## [2.1.1] - 2026-09-17

Patch release fixing the `SND_ENABLE_ASAN` build introduced in 2.1.0 and constraining the CI integration matrix. No public API change.

### Added
- Integration runners accept `--arch x64|x86` (repeatable) and `--exclude-substr <text>` to scope a run.

### Fixed
- **`SND_ENABLE_ASAN` (MSVC):** `/fsanitize=address` was applied to MASM sources (warning A4018), and ASan's C5072 ("without debug information") was promoted to an error by `/WX`. ASan flags are now scoped to C and ASan builds emit `/Zi` (plus `/wd5072`).
- **`SND_ENABLE_ASAN` runtime:** the MSVC runtime override used the invalid value `MultiThreadedDLLDebug`; it is now the valid `MultiThreaded[Debug]DLL`.

### Changed
- **CI integration matrix:** the hosted Windows image resolves x86/WOW64 syscall SSNs differently, causing the x86 syscall specs to fail there. CI now runs x64 in full and x86 without the syscall backends; the full matrix still runs locally.
- **CI sanitizer job removed:** the advisory AddressSanitizer job could not produce valid results on the hosted runner — an ASan-instrumented `unified.exe` fails to start without the MSVC ASan runtime DLL (`0xC0000135`), so every spec failed at launch and mutation cases falsely "passed." `SND_ENABLE_ASAN` remains a documented local option.

---

## [2.1.0] - 2026-09-17

Additive release. The public API is source-compatible with 2.0.0: new build options and an opt-in syscall cache were added, and several correctness bugs were fixed.

### Added
- **Syscall entry cache:** `snd_syscall_cache_enable()` memoizes resolved entries by function hash (disabled by default; bypassed for spoofed invocation). The PoCs expose it as `--sys-cache`.
- **Unit tests:** `tests/unit/` (`snd_unit_tests`, `SND_BUILD_UNIT_TESTS=ON`) covers status encoding, bounds/range helpers, string helpers, hashing, buffer lifecycle, parser rejection, and regressions for the guards fixed below.
- **AddressSanitizer option:** `SND_ENABLE_ASAN=ON` instruments the engine and its consumers while leaving reflectively-loaded test payloads uninstrumented.
- **Docs audit:** `scripts/audit_docs.py` verifies relative links, same-file anchors, balanced code fences, and that every documented `snd_*` identifier exists in the code tree.
- **CI:** `.github/workflows/tests.yml` runs the docs audit, the unit tests, and both loader integration matrices (`--mutate`) on Windows, plus an advisory ASan job. `requirements-dev.txt` pins `pefile`.

### Fixed
- **MSVC `SND_CHECK_NULL`:** the traditional MSVC preprocessor mis-expands the variadic argument-count selection, silently dropping the guard for 3-argument calls (e.g. `snd_om_knowndll_map`). The engine now compiles with `/Zc:preprocessor`.
- **Sort resolver:** guard the bubble sort against an empty table and bound the export-name copy, preventing an out-of-bounds table walk and a one-byte stack overflow on malformed NTDLL input.
- **Syscall pipeline:** `snd_syscall_invoke` rejects NULL `args`/`out_nt_status`; the invoker/gadget/spoof setters accept NULL to clear, matching their documented contract.

### Changed
- **PoC architecture:** a `unified_backend_t` (`pocs/src/backend.c`) binds the file/memory/module/process/thread tables once; shared `-a` parsing and usage helpers replace per-command duplication. Removed the unused `load_clean_ntdll` helper and the `syscall_cfg` module.
- **Build:** ARM64 configuration now fails fast (x86/x64 only); `build.bat tests` also builds and runs the unit tests; `generate_status_codes.py` adds a decimal column to `docs/status_codes.md`.

### Documentation
- Reorganized `docs/`: examples rewritten around the `unified` CLI, consistent per-domain README/`internals` pages, corrected parser/loader boundaries, and a rewritten architecture set and API reference (all links, anchors, and identifiers audited).
- Updated the root `README`, `SECURITY`, and `CONTRIBUTING` to match current capabilities and commands.

---

## [2.0.0] - 2026-09-14

First major-version break since 1.x. Headers, CMake targets, and PoCs are not source-compatible with 1.6.0. The engine is reorganized around explicit Windows ABI layers, a facility-encoded status system, file I/O as a primitive, and a single `unified` PoC.

### Breaking Changes
- **Status headers:** `sindri/common/status.h` is gone. Include `sindri/status.h` (pulled in by `sindri.h`). Codes are facility-encoded (`SND_MAKE_STATUS`) with per-domain enums and `*_status_to_string` helpers under `include/sindri/status/`, plus domain `status.h` files for parsers, loaders, injection, primitives, and syscalls.
- **No implicit `<windows.h>`:** Public and native sources no longer include the SDK unconditionally. SDK-backed translation units opt in with `SND_USE_WINDOWS_SDK=1`. Shared scalars live in `internal/windows/types.h`.
- **Disk helper removed:** `common/disk.h` / `disk.c` are replaced by `snd_file_api_t` (`snd_file_win`, `snd_file_nt`, `snd_file_sys`).
- **Syscall pipeline API:** Resolvers no longer take an NTDLL base (`snd_syscall_resolver_t` is `(DWORD hash, snd_syscall_entry_t *)`). `snd_syscall_set_ntdll` is removed; clean/active NTDLL is owned by `parsers/env/ntdll.h` (`snd_ntdll_set_clean`, lazy PEB init). Call `snd_syscall_invoke` instead of duplicating resolve-then-asm at each backend.
- **PoC targets:** `loader_winapi`, `loader_nowinapi`, `loader_noCRT_nowinapi`, `loader_coff`, `inject_classic`, `inject_apc`, and `heavens_gate` executables are gone. `SND_BUILD_PAYLOADS` builds `unified` only (`unified load|inject|hg`). CRT-less mode uses `snd_crtless_poc_entry` and a PEB frontend, not `main`.
- **Internal NT split:** `internal/nt/types.h` is replaced by `nt/base.h`, `nt/file.h`, `nt/process.h`, `nt/peb.h`, and `nt/api.h`.

### Major Additions
- **File primitive:** Bounded load-into-buffer via Win32, NTDLL, or syscalls (`NtCreateFile` / `NtReadFile` / `NtQueryInformationFile` hashes).
- **NTDLL parser:** Dedicated env parser for active PEB NTDLL and an optional clean mapped image used by SSN/gadget scans.
- **Facility status engine:** `src/status/` implements generic, CLI, and file facilities; domains own the rest. `snd_status_print` / `snd_status_to_string` dispatch by facility.
- **Shared opcode table:** `common/opcodes.h` for syscall/gadget scanners and relocation math.
- **Native process creation:** NT/syscall backends use `NtCreateUserProcess` and RTL process-parameter helpers; `CreateProcessW` was dropped from the hash manifest.

### Architecture & Refactoring
- **Internal header layers:** `internal/windows/` (ABI types, `PAGE_*`/`MEM_*`, PE/COFF image layouts), `internal/win32/` (callable Win32 API + CreateFile/Heap flags), `internal/nt/` (native layouts and `Nt*` typedefs). See [internal_boundaries.md](docs/architecture/internal_boundaries.md).
- **Syscall sources:** `syscalls.c` / `*_scan.c` / `asm/invoke_*.asm` become `pipeline.c`, `resolvers/`, `finders/`, and `invokers/`.
- **PE sections:** `section_utils` renamed to `section`.
- **Win32 backends:** `*_win.c` (files, memory, mapping, modules, process, thread) are compiled only when `SND_CRTLESS` is off, and those TUs get `SND_USE_WINDOWS_SDK=1`.
- **CRT-less engine:** Defines `SND_CRTLESS=1`, keeps CRT manifest, and uses `/Gs2147483647` so MSVC does not emit `__chkstk`.
- **Documentation:** Examples, building, and architecture docs describe `unified`, the status facilities, and the Windows/Win32/NT split.

### Removals
- `include/sindri/common/status.h`, `src/common/status.c`, `include/sindri/common/disk.h`, `src/common/disk.c`
- Per-technique PoC trees under `pocs/`
- `snd_syscall_set_ntdll` and resolver signatures that threaded an NTDLL base

---

## [1.6.0] - 2026-08-16

Seventh major release. The framework introduces the Early Bird APC Injection technique, new thread-level primitives, and a consolidation of Proof-of-Concept implementations.

### Major Additions
- **APC Injection Engine (`snd_inj_apc_*`)**: Implemented the Early Bird APC injection technique. Supports queueing user APCs to a suspended process's main thread and resuming it. Features full support for Shellcode, PE, and COFF payloads via `snd_inj_apc_shell`, `snd_inj_apc_pe`, and `snd_inj_apc_coff`.
- **Thread Operations API (`snd_thread_api_t`)**: Added a new primitive interface for remote thread manipulation. Includes capabilities for queueing APCs (`queue_apc`), resuming (`resume_thread`), and suspending threads (`suspend_thread`).
- **Process Creation Primitive**: Expanded the `snd_process_api_t` interface with `create_process` to support creating suspended targets for APC injection.
- **Unified PoC Architecture**: Consolidated scattered injection examples into robust `inject_classic` and `inject_apc` tools. Both PoCs now feature a CLI that dynamically dispatches to Shellcode, PE, or COFF pipelines based on user arguments.

### Fixed
- **PE Parser Stability**: Fixed a critical unsigned integer underflow in `snd_pe_rva_to_ptr` that caused an out-of-bounds memory access if a virtual address did not map to any valid PE section.

## [1.5.0] - 2026-07-20

Sixth major release. The framework introduces the SindriKit Mutation Engine (`SND_MORPH`), a pre-build pipeline that injects structural and instruction-level polymorphism into the compiled binary dynamically.

### Major Additions
- **Mutation Engine Orchestrator (`SND_MORPH`)**: Added CMake integration that intercepts compilation, creating an ephemeral `morphed/` source tree where a series of Python passes randomly mutate the codebase before it is compiled. Generates a completely unique static binary signature on every build.
- **C Source Mutator (`junk_c.py`)**: Automatically parses C code to inject volatile-backed opaque predicates of varying shapes (simple `if`, opaque `while`, dummy `switch`, `do-while`). Includes a robust brace and semicolon parser to safely buffer statements and prevent `C4702` (unreachable code) errors.
- **Assembly Polymorphism (`masm_mutate.py`)**: Mutates x86 and x64 MASM stubs with functional NOP equivalents (e.g. `xchg eax, eax`) and mathematically neutral, EFLAGS-preserving operations (e.g. `lea reg, [reg]`, `mov reg, reg`). Fully ABI-aware to prevent register clobbering.
- **Structural Scrambling (`struct_shuffle.py`)**: Randomizes the memory layout of internal C structures dynamically. Supports opt-in via `SND_SHUFFLE_START`/`SND_SHUFFLE_END` macros, respects nested structures, and safely skips preprocessor blocks.
- **Call Graph Splitting & Dead Functions**: The C mutator can now dynamically generate random `static` C functions packed with non-signatured math loops at the global scope, and invoke them from within unreachable opaque predicate branches to severely complicate static call graph analysis.

## [1.4.0] - 2026-07-13

Fifth major release. The framework introduces COFF Object Loading and Injection, enabling stealthy execution of Beacon Object Files (BOFs) locally and remotely.

### Major Additions
- **COFF Loader Engine (`snd_ldr_coff_load`)**: Implemented a complete reflective loader for unlinked COFF object files. Supports zero-copy parsing, section allocation, and base relocation.
- **BOF Symbol Resolution (`MODULE$Func`)**: The engine dynamically resolves external OS APIs declared via the BOF standard convention by loading the target module and locating the export, dynamically building IAT entries and x64 trampolines on the fly.
- **Classic COFF Injection (`snd_inj_classic_coff`)**: A new high-level orchestrator that fuses a local COFF loading context with the shared remote injection context. The image is baked locally and marshaled across process boundaries alongside packed argument buffers for remote BOF execution.
- **COFF Parser Subdomain**: A new robust, bounds-checked parser (`include/sindri/parsers/coff/`) for COFF headers, section headers, symbol tables, and string tables.

### Architecture & Refactoring
- **Test Infrastructure**: Expanded the automated test runner to process `.obj` fixtures and added dedicated BOF integration payloads (`test_coff_msgbox.c`, `test_coff_args.c`) to validate external symbol resolution and argument parsing.

---

## [1.3.1] - 2026-07-07

OpSec Patch release addressing deterministic telemetry in stack spoofing.

### Security & OpSec
- **Fat Frame Entropy:** Implemented a pseudo-randomizer in `snd_syscall_find_spoof_scan` to prevent deterministic stack spoofing telemetry. The engine now uses the target function's SSN hash, a static counter, and the ASLR-dependent memory addresses of the `ntdll` base and the entry struct to randomize the selection of Fat Frames. This ensures payloads do not spoof the exact same `kernel32.dll` function on every execution, shifting the stack trace dynamically.
- **Fat Frame Hardening:** Added strict bounds checking to the spoof scanner. It now rejects functions that use a Frame Register (which could break `RtlVirtualUnwind` offset calculations) and caps the selected `frame_size` to a maximum of 240 bytes to ensure it cannot overflow the pre-allocated local stack space inside the MASM stub.

---

## [1.3.0] - 2026-07-06

Fourth major release. The framework introduces Call Stack Spoofing to defeat EDR virtual unwinding telemetry.

### Major Additions
- **Advanced Stack Spoofing (`snd_syscall_spoofed_invoke_asm`)**: Implemented full Call Stack Spoofing natively into the execution pipeline using a dynamic JMP-Trampoline.
- **Dynamic Fat Frame Discovery (`snd_syscall_find_spoof_scan`)**: Automatically parses the Exception Directory (`.pdata`) of `kernel32.dll` to locate functions with massive shadow stack allocations (>= 120 bytes). Embeds the syscall return gadget inside this frame, tricking `RtlVirtualUnwind` into parsing a perfectly intact, legitimate call chain without desynchronization.
- **Pipeline Overhaul**: Added `pSpoofAddr` and `dwSpoofFrameSize` to `snd_syscall_entry_t`. Added `snd_syscall_set_spoof_finder` to configure the spoof engine.

---

## [1.2.0] - 2026-06-29

Third major release. The framework introduces indirect syscalls and significantly improves the execution pipeline's flexibility and operator experience.

### Major Additions
- **Indirect Syscalls**: Architecture updated to decouple SSN resolution from invocation. Supports switching between direct and indirect syscall invocation dynamically.
- **Gadget Finder (`snd_syscall_find_gadget_scan`)**: Dynamically locates the `syscall; ret` (x64) or OS-transition instructions (x86) from the natively loaded `ntdll.dll` in the PEB to properly masquerade the call stack.
- **x86/x64 Support**: Full indirect syscall assembly stubs for both architectures (`invoke_indirect_x64.asm`, `invoke_indirect_x86.asm`), including proper stack frame alignment and teardown.

### Architecture & Refactoring
- **Compile-Time Defaults (`SND_USE_DEFAULTS`)**: Added a CMake flag to pre-configure the pipeline's globals (invoker, gadget finder, and primary resolver). Implemented as a macro for OpSec to prevent linking unused scanner/ASM dependencies when disabled.
- **Pipeline Overhaul**: Replaced `snd_syscall_strategy_set` terminology with `snd_syscall_set_resolver` and added `snd_syscall_set_invoker` / `snd_syscall_set_gadget_finder` to manage the decoupled execution flow.
- **Documentation**: Extensive documentation overhaul across all primitives, examples, PoCs, and architecture files to reflect the new pipeline structure and OpSec considerations.

---

## [1.1.0] - 2026-06-26

Second major release. The framework grows from a reflective-loader-centric engine into a multi-domain toolkit with expanded primitives, reorganized headers, and comprehensive documentation.

### Major Additions
- **Injection Domain**: Introduced classic remote injection (`snd_inj_classic_pe`, `snd_inj_classic_shell`) driven by a shared `snd_inj_ctx_t` state machine.
- **Expanded Primitives**: Added Process and Mapping APIs (`snd_proc_*`, `snd_map_*`) and Object Manager support for `\KnownDlls\` bootstrapping.
- **Syscall Pipeline**: Introduced pluggable syscall strategies (`snd_syscall_resolve_ssn_scan`, `snd_syscall_resolve_ssn_sort`).
- **New PoCs**: Added `inject_shell` and `inject_pe` to demonstrate stealth remote injection profiles.

### Architecture & Refactoring
- **Parsers Restructuring**: Split parsing into `pe/` and `env/` (PEB walking) subdomains with a unified export resolver.
- **Syscall Subsystem**: Encapsulated NTDLL state; bootstrap now requires explicit `snd_syscall_set_ntdll` before direct syscall backends operate.
- **Common Infrastructure**: Split monolithic `helpers.h` and `nt_defs.h` into granular headers (`memory.h`, `string.h`, `debug.h`, `nt/types.h`, etc.) and added robust bounds checking.
- **Loader Enhancements**: Updated reflective loader to use `snd_ldr_pe_ctx_t` with explicit state tracking (`snd_pe_target_t`) and introduced new runtime FFI macros (`SND_CALL_EXPORT`).

### Removals & Deprecations
- Removed legacy named gate resolvers (Hell's Gate, Halo's Gate, Tartarus, VelesReek) in favor of generic SSN strategies.
- Removed monolithic flat headers (`helpers.h`, `nt_defs.h`) and legacy parsing code.
- Removed implicit backend symbols (`snd_mem_native`, `snd_mod_native`) to enforce explicit `_nt` and `_sys` profiles.

---

## [1.0.1] - 2026-06-22

### Fixed
- **Loaders**: Fixed an access violation in `native_load_library` caused by resolving `LdrLoadDll` from an unmapped/disk NTDLL image. The loader now strictly resolves via the active PEB to maintain loader lock integrity.

---

## [1.0.0] - 2026-06-22

SindriKit is a Windows evasion toolkit written in C. This first release provides the core engine, focusing on a Dependency Injection architecture that separates offensive techniques from underlying OS execution mechanics.

### Major Additions
- **Syscall Resolution**: Dynamic SSN resolution with a cascading fallback pipeline supporting Hell's Gate, Halo's Gate, Tartarus' Gate, and VelesReek.
- **Kernel-State Bootstrapping**: Maps unhooked system modules directly from the `\KnownDlls` Object Manager directory.
- **Reflective Loader**: A fully functional 8-stage in-memory PE loader built on the framework, capable of executing entirely via direct syscalls.
- **Algorithm Agility**: Compile-time API hashing (DJB2 or FNV1A) via CMake.
- **PE Parser**: Custom, bounds-checked PE32/PE32+ parser with explicit state tracking (`is_mapped`).
- **Dynamic FFI**: Custom MASM assembly bridges for executing arbitrary functions safely.
