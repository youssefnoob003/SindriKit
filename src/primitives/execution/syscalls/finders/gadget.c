#include <sindri/common/macros.h>
#include <sindri/common/memory.h>
#include <sindri/common/opcodes.h>
#include <sindri/internal/windows/image.h>
#include <sindri/internal/windows/types.h>
#include <sindri/parsers/env/ntdll.h>
#include <sindri/parsers/pe/parser.h>
#include <sindri/parsers/pe/section.h>
#include <sindri/primitives/status.h>
#include <sindri/primitives/syscalls.h>
#include <sindri_hashes.h>

#if defined(_WIN64)
static PVOID find_syscall_ret_in_range(const void *base, SIZE_T image_size, const BYTE *start, SIZE_T window) {
    for (SIZE_T i = 0; i < window; i++) {
        if (!snd_memory_ptr_bounds_check(base, image_size, start + i, 3)) {
            break;
        }
        if (start[i] == SND_OPCODE_SYSCALL_0 && start[i + 1] == SND_OPCODE_SYSCALL_1 && start[i + 2] == SND_OPCODE_RET) {
            return (PVOID)(ULONG_PTR)(start + i);
        }
    }
    return NULL;
}
#endif

snd_status_t snd_syscall_find_gadget_scan(snd_syscall_entry_t *entry) {
    SND_CHECK_NULL(entry, entry->dwHash);

    PVOID                  ntdll_base = NULL;
    const snd_pe_parser_t *parser     = NULL;
    FARPROC                exec_addr  = NULL;

    SND_TRY(snd_ntdll_get_active_base(&ntdll_base));
    SND_TRY(snd_ntdll_get_active_parser(&parser));
    SND_TRY(snd_ntdll_get_active_export(entry->dwHash, &exec_addr));

    SIZE_T image_size = SND_PE_GET_NT_FIELD(parser, OptionalHeader.SizeOfImage);

#if defined(_WIN64)
    PVOID gadget = find_syscall_ret_in_range(ntdll_base, image_size, (const BYTE *)exec_addr, 32);
    if (gadget != NULL) {
        entry->pSyscallAddr = gadget;
        return SND_OK;
    }

    /* Fallback when target stub is hooked: search executable sections of active ntdll. */
    if (parser->section_head != NULL) {
        for (DWORD s = 0; s < parser->sections_count; s++) {
            const SND_IMAGE_SECTION_HEADER *sec = &parser->section_head[s];
            if ((sec->Characteristics & SND_IMAGE_SCN_MEM_EXECUTE) == 0) {
                continue;
            }
            DWORD loaded = snd_pe_section_loaded_size(sec);
            if (loaded < 3 || sec->VirtualAddress >= image_size) {
                continue;
            }
            SIZE_T avail = (SIZE_T)(image_size - sec->VirtualAddress);
            SIZE_T scan  = SND_MIN((SIZE_T)loaded, avail);
            gadget       = find_syscall_ret_in_range(ntdll_base, image_size,
                                                     (const BYTE *)SND_PTR_ADD(ntdll_base, sec->VirtualAddress), scan);
            if (gadget != NULL) {
                entry->pSyscallAddr = gadget;
                return SND_OK;
            }
        }
    }

    return SND_ERR_CTX(SND_STATUS_GADGET_NOT_FOUND, "No syscall; ret gadget found in active ntdll for hash 0x%08X",
                       entry->dwHash);
#elif defined(_WIN32)
    BYTE *ptr = (BYTE *)exec_addr;

    if (snd_memory_ptr_bounds_check(ntdll_base, image_size, ptr, 7) && ptr[0] == SND_OPCODE_MOV_EAX_IMM32 &&
        (ptr[5] == 0xBA || ptr[5] == 0x8D || ptr[5] == 0x64 || ptr[5] == SND_OPCODE_MODRM_FF)) {
        entry->pSyscallAddr = (PVOID)&ptr[5];
        return SND_OK;
    }

    /* Fallback when target stub is hooked: borrow transition tail from an unhooked clean core stub. */
    FARPROC fallback_addr = NULL;
    if (SND_SUCCEEDED(snd_ntdll_get_active_export(SND_HASH_NTCLOSE, &fallback_addr))) {
        BYTE *fb = (BYTE *)fallback_addr;
        if (snd_memory_ptr_bounds_check(ntdll_base, image_size, fb, 7) && fb[0] == SND_OPCODE_MOV_EAX_IMM32 &&
            (fb[5] == 0xBA || fb[5] == 0x8D || fb[5] == 0x64 || fb[5] == SND_OPCODE_MODRM_FF)) {
            entry->pSyscallAddr = (PVOID)&fb[5];
            return SND_OK;
        }
    }

    return SND_ERR_CTX(SND_STATUS_GADGET_NOT_FOUND, "No x86 sysenter stub pattern found for hash 0x%08X",
                       entry->dwHash);
#else
    return SND_ERR_CTX(SND_STATUS_ARCH_MISMATCH, "Gadget scan unsupported on target architecture");
#endif
}
