# Syscall Resolution Engines

SindriKit ships two built-in SSN resolvers. Both implement `snd_syscall_resolver_t` and plug into the cascading pipeline via `snd_syscall_set_resolver` / `snd_syscall_add_resolver`.

| Resolver | File | Hook resistance |
|---|---|---|
| `snd_syscall_resolve_ssn_scan` | `resolvers/scan.c` | Neighbor scan fallback when stub bytes are patched |
| `snd_syscall_resolve_ssn_sort` | `resolvers/sort.c` | Does not read stub bytes; derives SSN from export order |

---

## Scan resolver (`snd_syscall_resolve_ssn_scan`)

### Algorithm

1. Resolve export address via `snd_pe_get_export_address_hash(ntdll, SND_SYS_DLL_SIZE_DEFAULT, func_hash, …)`.
2. Read stub bytes at the export address.
3. Extract SSN from the canonical pattern:
   - **x64:** `4C 8B D1 B8 xx xx` (`mov r10, rcx; mov eax, SSN`)
   - **x86:** `B8 xx xx` (`mov eax, SSN`)
4. If pattern mismatch (typical when inline-hooked), run **neighbor search**.

### Neighbor search

When the target stub is hooked, scans adjacent syscall stubs above and below in memory (step 32 bytes on x64, 16 on x86). For each neighbor with a valid pattern, derives the target SSN by offset index — the same technique family as Halo's Gate.

Caps search at 500 neighbors per direction. Returns `SND_STATUS_SSN_NOT_FOUND` if no valid neighbor is found.

### Output

Populates all `snd_syscall_entry_t` fields: `pAddress`, `dwHash`, `wSystemCall`.

### When to use

- **Primary strategy** — fast path when stubs are unhooked or only partially hooked
- Works well with **clean KnownDlls** `ntdll` where stubs are pristine

---

## Sort resolver (`snd_syscall_resolve_ssn_sort`)

### Algorithm

1. **One-time table build** (`build_syscall_table`):
   - Parse `ntdll` export directory
   - Collect exports prefixed with `Zw`
   - Normalize names to `Nt*` (`ZwCreateFile` → hash of `NtCreateFile`)
   - Store `{hash, address}` pairs
   - **Sort by address ascending**
2. **Lookup:** find matching hash; **array index = SSN**

Windows maps `Zw*` stubs sequentially in memory; sorted export order correlates with SSN assignment.

### Caching

The sorted table is built under a spinlock and automatically rebuilt whenever `snd_ntdll_get_clean_generation()` changes (after `snd_ntdll_set_clean`). Subsequent resolves are O(n) linear scan over cached entries (n ≤ `SND_MAX_SYSCALLS` = 1024; returns `SND_STATUS_SYSCALL_TABLE_OVERFLOW` if exceeded).

### Output

Sets `entry_out->wSystemCall` to the table index. Does **not** populate `pAddress` or `dwHash` — sufficient for the invoker which only needs the SSN.

### When to use

- **Fallback strategy** when scan fails (heavy hooking, patched stub bytes)
- Immune to inline hooks on individual stubs because SSN is derived from export layout, not stub disassembly

---

## Recommended pipeline

PoCs and production profiles typically register both:

```c
snd_syscall_set_resolver(snd_syscall_resolve_ssn_scan);
snd_syscall_add_resolver(snd_syscall_resolve_ssn_sort);
snd_syscall_set_invoker(snd_syscall_indirect_invoke_asm);
snd_syscall_set_gadget_finder(snd_syscall_find_gadget_scan);
```

Evaluation order:

1. Try scan (cheap, accurate on clean stubs)
2. On failure, try sort (hook-resistant)

---

## Custom resolvers

Any function matching `snd_syscall_resolver_t` can be registered:

```c
snd_status_t my_resolver(DWORD func_hash, snd_syscall_entry_t *entry_out) {
    // populate entry_out->wSystemCall (required)
    // optionally pAddress, dwHash
    return SND_OK;
}

snd_syscall_add_resolver(my_resolver);
```

Maximum **4** strategies in the chain.

---

## Gadget finder (`snd_syscall_find_gadget_scan`)

**Source:** `finders/gadget.c`

Resolves the target function address from the natively loaded NTDLL (via PEB walk, not the user-supplied NTDLL image) and scans for a transition gadget.

### Algorithm

1. Get the natively loaded `ntdll.dll` base via `snd_peb_get_module_base_hash`.
2. Resolve the export address of the target function using its hash.
3. Scan forward up to 32 bytes for the transition signature:
   - **x64:** `syscall; ret` (`0F 05 C3`)
   - **x86:** Entry point + 5 bytes (skips `mov eax, SSN` and enters the OS-specific transition)

### Output

Populates `entry->pSyscallAddr` with the gadget address.

### When to use

Required when using `snd_syscall_indirect_invoke_asm`. The gadget finder runs automatically during `snd_syscall_resolve` if `g_syscall_gadget_finder` is set.

> [!IMPORTANT]
> The gadget finder uses the **natively loaded** NTDLL from the process PEB, not the user-supplied NTDLL image. This ensures the gadget points to executable memory regardless of how the SSN source was obtained (disk load, KnownDlls map, etc.).

---

## Spoof finder (`snd_syscall_find_spoof_scan`)

**Source:** `finders/spoof.c`

Discovers unwind-verified frames across system DLLs to construct an unwind-clean synthetic call stack (x64) or single-frame `RET` trampoline (x86).

### Algorithm (x64)

On x64, `snd_syscall_find_spoof_scan` + `snd_syscall_spoofed_invoke_asm` synthesize a `.pdata`-valid call chain ending cleanly at `0x0`, eliminating exposed caller return addresses while returning straight to the ASM `Fixup` epilogue via `JMP QWORD PTR [reg]`:

```text
ntdll!<syscall> -> <kernelbase|kernel32>!<Func0> (JMP [reg])
                -> <kernelbase|kernel32>!<Func1> (post-CALL, optional)
                -> kernel32!BaseThreadInitThunk (post-CALL)
                -> ntdll!RtlUserThreadStart (post-CALL)
                -> 0x0000000000000000
```

1. Resolve active PEB bases for `kernelbase.dll` (if loaded), `kernel32.dll`, and `ntdll.dll`.
2. Resolve thread root anchors (`kernel32!BaseThreadInitThunk` and `ntdll!RtlUserThreadStart`) via `snd_pe_find_runtime_function` and `snd_pe_get_unwind_frame_info`, preferring authentic post-`CALL` return sites (`0xE8` / `0xFF 0x15` / `0xFF 0xD0..D7`) inside `[BeginAddress + SizeOfProlog, EndAddress)`.
3. Parse `.pdata` (`RUNTIME_FUNCTION`) and `UNWIND_INFO` (`Version 1/2`, `SND_UNW_FLAG_CHAININFO`, `UWOP_EPILOG`) across executable sections (preferring `kernelbase.dll`, then `kernel32.dll`, with `ntdll.dll` fallback for `fixup_pool` only). Reject `frame_register != 0` (`UWOP_SET_FPREG`) and `UWOP_PUSH_MACHFRAME`.
4. Populate thread-safe cached pools (`g_spoof_lock`):
   - `fixup_pool[32]`: functions matching `128 <= stack_frame_size <= 512` (16B-aligned) containing `JMP QWORD PTR [rbx]` (`FF 23`), `[rsi]` (`FF 26`), or `[rdi]` (`FF 27`).
   - `caller_pool[32]`: functions matching `64 <= stack_frame_size <= 512` containing a `.pdata`-verified `0xE8 rel32` or aligned `0xFF 0x15` post-`CALL` site.
5. **Entropy Rotation:** Select indices using mixed `KUSER_SHARED_DATA->SystemTime.LowPart` (`0x7FFE0014`), call count, function hash, and entry pointer entropy, enforcing total chain size `<= SND_SPOOF_CHAIN_MAX_SIZE` (`1792` bytes, fitting inside `spoofed_x64.asm`'s `sub rsp, 2048` frame reservation; drops Frame 1 to a 3-frame chain if required).
6. Populate `entry->spoofChain`, mirroring Frame 0 into `entry->pSpoofAddr` and `entry->dwSpoofFrameSize`. `spoofed_x64.asm` pivots `RSP` inside its local stack reservation, places `&Fixup` at `[rbp - 8]` above the `0x0` terminator (out of `RtlVirtualUnwind`'s reach), points `RBX`/`RSI`/`RDI` at `[rbp - 8]`, and falls back to legacy single-frame spoofing when `args->spoof_chain == NULL`.

> [!NOTE]
> **CET Shadow Stack Limitation:** Hardware-enforced User-mode Shadow Stacks (Intel CET-SS / `/CETCOMPAT`) verify `ret` targets in hardware; synthetic `RSP` manipulation triggers `#CP` in CET-SS-enabled processes.

### Algorithm (x86)

x86 does not use `.pdata` for exception handling. The scanner clears `entry->spoofChain` (`frame_count = 0`) and falls back to resolving `BaseThreadInitThunk` and scanning for a `RET` (`0xC3`) gadget.

### When to use

Required when using `snd_syscall_spoofed_invoke_asm`. The spoof finder runs automatically during `snd_syscall_resolve` if `g_syscall_spoof_finder` is set.

---

## Dependencies

Both resolvers depend on:

- Valid clean NTDLL base configured (via `snd_ntdll_set_clean`)
- PE export parsing (`snd_pe_get_export_address_hash` for scan; manual EAT walk for sort)
- Compile-time function hashes from `sindri_hashes.h` / `config/hashes.ini`

---

## See also

- [Pipeline](pipeline.md) — bootstrap and invocation
- [API reference](../../api_reference.md)
