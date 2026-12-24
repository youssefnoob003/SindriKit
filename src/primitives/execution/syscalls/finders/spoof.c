#include <common/spinlock.h>
#include <sindri/common/debug.h>
#include <sindri/common/macros.h>
#include <sindri/common/memory.h>
#include <sindri/common/opcodes.h>
#include <sindri/internal/nt/base.h>
#include <sindri/internal/windows/types.h>
#include <sindri/parsers/env/peb.h>
#include <sindri/parsers/pe/exports.h>
#include <sindri/parsers/pe/parser.h>
#include <sindri/parsers/pe/utils.h>
#include <sindri/primitives/status.h>
#include <sindri/primitives/syscalls.h>
#include <sindri_hashes.h>

#define SND_SPOOF_POOL_CAP 32

typedef struct {
    PVOID gadget;
    DWORD frame_size;
} snd_spoof_gadget_t;

static snd_spinlock_t     g_spoof_lock                    = 0;
static PVOID              g_spoof_k32_base                = NULL;
static snd_spoof_gadget_t g_spoof_pool[SND_SPOOF_POOL_CAP];
static ULONG              g_spoof_pool_count              = 0;
static ULONG              g_spoof_call_count              = 0;

static snd_status_t populate_spoof_pool(PVOID kernel32, snd_spoof_gadget_t *pool_out, ULONG *count_out) {
    *count_out = 0;

    snd_buffer_t    buf    = {.data = kernel32, .size = SND_SYS_DLL_SIZE_DEFAULT};
    snd_pe_parser_t parser = {0};
    SND_TRY(snd_pe_parse(&buf, TRUE, &parser));

    SIZE_T image_size = SND_PE_GET_NT_FIELD(&parser, OptionalHeader.SizeOfImage);

#if defined(_WIN64)
    SND_IMAGE_DATA_DIRECTORY exc_dir = {0};
    if (SND_FAILED(snd_pe_get_directory(&parser, SND_IMAGE_DIRECTORY_ENTRY_EXCEPTION, &exc_dir)) ||
        exc_dir.VirtualAddress == 0 || exc_dir.Size < sizeof(SND_IMAGE_RUNTIME_FUNCTION) ||
        !snd_memory_bounds_check(image_size, exc_dir.VirtualAddress, exc_dir.Size)) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Invalid kernel32 exception directory");
    }

    PSND_IMAGE_RUNTIME_FUNCTION pdata = (PSND_IMAGE_RUNTIME_FUNCTION)SND_PTR_ADD(kernel32, exc_dir.VirtualAddress);
    DWORD                       count = exc_dir.Size / sizeof(*pdata);

    for (DWORD i = 0; i < count && *count_out < SND_SPOOF_POOL_CAP; i++) {
        DWORD begin      = pdata[i].BeginAddress;
        DWORD end        = pdata[i].EndAddress;
        DWORD unwind_rva = pdata[i].u.UnwindInfoAddress;

        if (!unwind_rva || (unwind_rva & 3) || !snd_memory_bounds_check(image_size, unwind_rva, 4)) {
            continue;
        }

        PBYTE unwind_info = (PBYTE)SND_PTR_ADD(kernel32, unwind_rva);
        BYTE  version     = unwind_info[0] & 7;
        BYTE  flags       = unwind_info[0] >> 3;
        BYTE  frame_reg   = unwind_info[3] & 0x0F;
        BYTE  code_count  = unwind_info[2];

        if ((version != 1 && version != 2) || (flags & 4) != 0 || frame_reg != 0) {
            continue;
        }

        if (!snd_memory_bounds_check(image_size, unwind_rva, 4 + ((SIZE_T)code_count * sizeof(WORD)))) {
            continue;
        }

        DWORD frame_size  = 0;
        BOOL  unsupported = FALSE;
        PWORD codes       = (PWORD)(unwind_info + 4);

        for (BYTE c = 0; c < code_count; c++) {
            BYTE op   = (codes[c] >> 8) & 0x0F;
            BYTE info = (codes[c] >> 12) & 0x0F;

            switch (op) {
            case 0: /* UWOP_PUSH_NONVOL */
                if (SND_ADD_OVERFLOWS_DWORD(frame_size, 8)) {
                    unsupported = TRUE;
                } else {
                    frame_size += 8;
                }
                break;

            case 1: /* UWOP_ALLOC_LARGE */
                if (info == 0) {
                    if (c + 1 >= code_count) {
                        unsupported = TRUE;
                        break;
                    }
                    DWORD alloc = (DWORD)codes[++c] * 8u;
                    if (SND_ADD_OVERFLOWS_DWORD(frame_size, alloc)) {
                        unsupported = TRUE;
                    } else {
                        frame_size += alloc;
                    }
                } else if (info == 1) {
                    if (c + 2 >= code_count) {
                        unsupported = TRUE;
                        break;
                    }
                    DWORD alloc = (DWORD)codes[c + 1] | ((DWORD)codes[c + 2] << 16);
                    c += 2;
                    if (SND_ADD_OVERFLOWS_DWORD(frame_size, alloc)) {
                        unsupported = TRUE;
                    } else {
                        frame_size += alloc;
                    }
                } else {
                    unsupported = TRUE;
                }
                break;

            case 2: { /* UWOP_ALLOC_SMALL */
                DWORD alloc = (DWORD)(info + 1) * 8u;
                if (SND_ADD_OVERFLOWS_DWORD(frame_size, alloc)) {
                    unsupported = TRUE;
                } else {
                    frame_size += alloc;
                }
                break;
            }

            case 6: /* UWOP_EPILOG (1-slot v2 descriptor, 0 stack allocation) */
                break;

            case 4: /* UWOP_SAVE_NONVOL */
            case 8: /* UWOP_SAVE_XMM128 */
                if (c + 1 >= code_count) {
                    unsupported = TRUE;
                } else {
                    c++;
                }
                break;

            case 5: /* UWOP_SAVE_NONVOL_FAR */
            case 9: /* UWOP_SAVE_XMM128_FAR */
                if (c + 2 >= code_count) {
                    unsupported = TRUE;
                } else {
                    c += 2;
                }
                break;

            case 3:  /* UWOP_SET_FPREG */
            case 10: /* UWOP_PUSH_MACHFRAME */
            default:
                unsupported = TRUE;
                break;
            }

            if (unsupported) {
                break;
            }
        }

        if (unsupported || SND_ADD_OVERFLOWS_DWORD(frame_size, 8)) {
            continue;
        }
        frame_size += 8; /* Return address slot */

        if (frame_size < SND_SPOOF_FRAME_MIN_SIZE || frame_size > SND_SPOOF_FRAME_MAX_SIZE) {
            continue;
        }

        if (end <= begin || (end - begin) > SND_SPOOF_MAX_FUNCTION_SIZE ||
            !snd_memory_bounds_check(image_size, begin, end - begin)) {
            continue;
        }

        PBYTE fn_start = (PBYTE)SND_PTR_ADD(kernel32, begin);
        PBYTE fn_end   = (PBYTE)SND_PTR_ADD(kernel32, end);

        for (PBYTE p = fn_start; p < fn_end; p++) {
            if (p[0] == SND_OPCODE_RET) {
                pool_out[*count_out].gadget     = p;
                pool_out[*count_out].frame_size = frame_size;
                (*count_out)++;
                break;
            }
        }
    }
#else
    FARPROC exec_addr = NULL;
    SND_TRY(snd_pe_get_export_address_hash(&parser, SND_HASH_BASETHREADINITTHUNK, &exec_addr, NULL));

    PBYTE scanner = (PBYTE)exec_addr;
    for (int i = 0; i < SND_SPOOF_MAX_GADGET_SCAN && *count_out < SND_SPOOF_POOL_CAP; i++) {
        if (snd_memory_ptr_bounds_check(kernel32, image_size, scanner + i, 1) && scanner[i] == SND_OPCODE_RET) {
            pool_out[*count_out].gadget     = scanner + i;
            pool_out[*count_out].frame_size = 0;
            (*count_out)++;
        }
        if (i > 0 && *count_out < SND_SPOOF_POOL_CAP && (ULONG_PTR)scanner >= (ULONG_PTR)kernel32 + (ULONG_PTR)i &&
            snd_memory_ptr_bounds_check(kernel32, image_size, scanner - i, 1) && scanner[-i] == SND_OPCODE_RET) {
            pool_out[*count_out].gadget     = scanner - i;
            pool_out[*count_out].frame_size = 0;
            (*count_out)++;
        }
    }
#endif

    if (*count_out == 0) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "No valid spoof gadget found in kernel32");
    }
    return SND_OK;
}

snd_status_t snd_syscall_find_spoof_scan(snd_syscall_entry_t *entry) {
    SND_CHECK_NULL(entry, entry->pSyscallAddr);

    PVOID kernel32 = NULL;
    SND_TRY(snd_peb_get_module_base_hash(SND_HASH_KERNEL32_DLL, &kernel32));

    snd_spinlock_acquire(&g_spoof_lock);
    BOOL needs_init = (g_spoof_k32_base != kernel32 || g_spoof_pool_count == 0);
    snd_spinlock_release(&g_spoof_lock);

    if (needs_init) {
        snd_spoof_gadget_t local_pool[SND_SPOOF_POOL_CAP] = {0};
        ULONG              local_count                    = 0;
        SND_TRY(populate_spoof_pool(kernel32, local_pool, &local_count));

        snd_spinlock_acquire(&g_spoof_lock);
        if (g_spoof_k32_base != kernel32 || g_spoof_pool_count == 0) {
            for (ULONG i = 0; i < local_count; i++) {
                g_spoof_pool[i] = local_pool[i];
            }
            g_spoof_pool_count = local_count;
            g_spoof_k32_base   = kernel32;
        }
        snd_spinlock_release(&g_spoof_lock);
    }

    ULONG              system_time = *(volatile ULONG *)(ULONG_PTR)SND_KUSER_SHARED_DATA_SYSTEM_TIME;
    ULONG              entropy     = (ULONG)((ULONG_PTR)kernel32 & 0xFFFFFFFF) ^ (ULONG)((ULONG_PTR)entry & 0xFFFFFFFF) ^ system_time;
    snd_spoof_gadget_t selected    = {0};

    snd_spinlock_acquire(&g_spoof_lock);
    ULONG idx = (entry->dwHash + ++g_spoof_call_count + entropy) % g_spoof_pool_count;
    selected  = g_spoof_pool[idx];
    snd_spinlock_release(&g_spoof_lock);

    entry->pSpoofAddr       = selected.gadget;
    entry->dwSpoofFrameSize = selected.frame_size;

    DWORD gadget_rva = (DWORD)SND_PTR_DELTA(selected.gadget, kernel32);
    (void)gadget_rva;
    SND_DEBUG_PRINT("[+] Spoof Gadget RVA: 0x%X (Frame Size: 0x%X)\n", gadget_rva, entry->dwSpoofFrameSize);

    return SND_OK;
}
