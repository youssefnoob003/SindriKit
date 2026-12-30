#include <sindri/common/macros.h>
#include <sindri/common/memory.h>
#include <sindri/internal/windows/pe.h>
#include <sindri/parsers/pe/status.h>
#include <sindri/parsers/pe/unwind.h>
#include <sindri/status/core.h>

snd_status_t snd_pe_find_runtime_function(PVOID image_base, SIZE_T image_size, const SND_IMAGE_DATA_DIRECTORY *exc_dir,
                                          DWORD rva, PSND_IMAGE_RUNTIME_FUNCTION entry_out) {
    SND_CHECK_NULL(image_base, exc_dir, entry_out);
    snd_memzero(entry_out, sizeof(*entry_out));

    if (exc_dir->VirtualAddress == 0 || exc_dir->Size == 0) {
        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_MISSING);
    }

    if (exc_dir->Size < sizeof(SND_IMAGE_RUNTIME_FUNCTION) ||
        !snd_memory_bounds_check(image_size, exc_dir->VirtualAddress, exc_dir->Size)) {
        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
    }

    const SND_IMAGE_RUNTIME_FUNCTION *table =
        (const SND_IMAGE_RUNTIME_FUNCTION *)SND_PTR_ADD(image_base, exc_dir->VirtualAddress);
    DWORD count = exc_dir->Size / (DWORD)sizeof(SND_IMAGE_RUNTIME_FUNCTION);

    DWORD low  = 0;
    DWORD high = count;

    while (low < high) {
        DWORD mid = low + ((high - low) / 2u);
        if (rva < table[mid].BeginAddress) {
            high = mid;
        } else if (rva >= table[mid].EndAddress) {
            low = mid + 1u;
        } else {
            if (table[mid].BeginAddress >= table[mid].EndAddress || (SIZE_T)table[mid].EndAddress > image_size) {
                return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
            }
            *entry_out = table[mid];
            return SND_OK;
        }
    }

    return SND_ERR_CTX(SND_STATUS_DIRECTORY_ENTRY_MISSING, "No .pdata entry covers RVA 0x%08X", rva);
}

snd_status_t snd_pe_get_unwind_frame_info(PVOID image_base, SIZE_T image_size, const SND_IMAGE_RUNTIME_FUNCTION *fn,
                                          snd_pe_unwind_frame_t *info_out) {
    SND_CHECK_NULL(image_base, fn, info_out);
    snd_memzero(info_out, sizeof(*info_out));

    DWORD curr_unwind_rva = fn->u.UnwindInfoAddress;
    DWORD total_alloc     = 0;
    BYTE  primary_prolog  = 0;
    BYTE  primary_flags   = 0;
    BOOL  saw_primary     = FALSE;

    for (DWORD depth = 0; depth < SND_PE_MAX_UNWIND_CHAIN_DEPTH; depth++) {
        if (curr_unwind_rva == 0) {
            return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
        }

        if ((curr_unwind_rva & 1u) != 0) {
            DWORD indirect_rva = curr_unwind_rva & ~1u;
            if ((indirect_rva & 3u) != 0 ||
                !snd_memory_bounds_check(image_size, indirect_rva, sizeof(SND_IMAGE_RUNTIME_FUNCTION))) {
                return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
            }
            const SND_IMAGE_RUNTIME_FUNCTION *primary_fn =
                (const SND_IMAGE_RUNTIME_FUNCTION *)SND_PTR_ADD(image_base, indirect_rva);
            curr_unwind_rva = primary_fn->u.UnwindInfoAddress;
            continue;
        }

        if ((curr_unwind_rva & 3u) != 0 || !snd_memory_bounds_check(image_size, curr_unwind_rva, 4u)) {
            return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
        }

        const BYTE *unwind_info = (const BYTE *)SND_PTR_ADD(image_base, curr_unwind_rva);
        BYTE        version     = (BYTE)(unwind_info[0] & 0x07u);
        BYTE        flags       = (BYTE)((unwind_info[0] >> 3) & 0x1Fu);
        BYTE        prolog_size = unwind_info[1];
        BYTE        code_count  = unwind_info[2];
        BYTE        frame_reg   = (BYTE)(unwind_info[3] & 0x0Fu);

        if (version != 1u && version != 2u) {
            return SND_ERR_CTX(SND_STATUS_UNSUPPORTED, "Unsupported UNWIND_INFO version: %u", version);
        }
        if (frame_reg != 0) {
            return SND_ERR_CTX(SND_STATUS_UNSUPPORTED, "Frame-register unwind (%u) not supported", frame_reg);
        }
        if ((flags & SND_UNW_FLAG_CHAININFO) != 0 &&
            (flags & (SND_UNW_FLAG_EHANDLER | SND_UNW_FLAG_UHANDLER)) != 0) {
            return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
        }

        if (!saw_primary) {
            primary_prolog = prolog_size;
            primary_flags  = flags;
            saw_primary    = TRUE;
        }

        DWORD  aligned_codes = ((DWORD)code_count + 1u) & ~1u;
        SIZE_T info_bytes    = 4u + ((SIZE_T)aligned_codes * sizeof(WORD));
        if (!snd_memory_bounds_check(image_size, curr_unwind_rva, info_bytes)) {
            return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
        }

        const WORD *codes = (const WORD *)SND_PTR_ADD(unwind_info, 4u);

        for (DWORD c = 0; c < (DWORD)code_count; c++) {
            BYTE op   = (BYTE)((codes[c] >> 8) & 0x0Fu);
            BYTE info = (BYTE)((codes[c] >> 12) & 0x0Fu);

            switch (op) {
            case SND_UWOP_PUSH_NONVOL:
                if (SND_ADD_OVERFLOWS_DWORD(total_alloc, 8u)) {
                    return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                }
                total_alloc += 8u;
                break;

            case SND_UWOP_ALLOC_LARGE:
                if (info == 0) {
                    if (c + 1u >= (DWORD)code_count) {
                        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                    }
                    DWORD slots = (DWORD)codes[++c];
                    if (slots > SND_MAX_DWORD / 8u) {
                        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                    }
                    DWORD alloc = slots * 8u;
                    if (SND_ADD_OVERFLOWS_DWORD(total_alloc, alloc)) {
                        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                    }
                    total_alloc += alloc;
                } else if (info == 1) {
                    if (c + 2u >= (DWORD)code_count) {
                        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                    }
                    DWORD alloc = (DWORD)codes[c + 1u] | ((DWORD)codes[c + 2u] << 16);
                    c += 2u;
                    if (SND_ADD_OVERFLOWS_DWORD(total_alloc, alloc)) {
                        return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                    }
                    total_alloc += alloc;
                } else {
                    return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                }
                break;

            case SND_UWOP_ALLOC_SMALL: {
                DWORD alloc = ((DWORD)info + 1u) * 8u;
                if (SND_ADD_OVERFLOWS_DWORD(total_alloc, alloc)) {
                    return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                }
                total_alloc += alloc;
                break;
            }

            case SND_UWOP_SAVE_NONVOL:
            case SND_UWOP_SAVE_XMM128:
                if (c + 1u >= (DWORD)code_count) {
                    return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                }
                c++;
                break;

            case SND_UWOP_SAVE_NONVOL_FAR:
            case SND_UWOP_SAVE_XMM128_FAR:
                if (c + 2u >= (DWORD)code_count) {
                    return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
                }
                c += 2u;
                break;

            case SND_UWOP_EPILOG:
                if (version != 2u) {
                    return SND_ERR_CTX(SND_STATUS_UNSUPPORTED, "UWOP_EPILOG requires UNWIND_INFO version 2 (got %u)",
                                       version);
                }
                break;

            case SND_UWOP_SET_FPREG:
            case SND_UWOP_SPARE_CODE:
            case SND_UWOP_PUSH_MACHFRAME:
            default:
                return SND_ERR_CTX(SND_STATUS_UNSUPPORTED, "Unsupported UNWIND_CODE op: %u", op);
            }
        }

        if ((flags & SND_UNW_FLAG_CHAININFO) != 0) {
            SIZE_T chain_off = (SIZE_T)curr_unwind_rva + info_bytes;
            if (!snd_memory_bounds_check(image_size, chain_off, sizeof(SND_IMAGE_RUNTIME_FUNCTION))) {
                return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
            }
            const SND_IMAGE_RUNTIME_FUNCTION *chained =
                (const SND_IMAGE_RUNTIME_FUNCTION *)SND_PTR_ADD(image_base, chain_off);
            curr_unwind_rva = chained->u.UnwindInfoAddress;
            continue;
        }

        if (SND_ADD_OVERFLOWS_DWORD(total_alloc, 8u)) {
            return SND_ERR(SND_STATUS_DIRECTORY_ENTRY_INVALID);
        }

        info_out->stack_frame_size = total_alloc + 8u;
        info_out->prolog_size      = primary_prolog;
        info_out->frame_register   = 0;
        info_out->flags            = primary_flags;
        return SND_OK;
    }

    return SND_ERR_CTX(SND_STATUS_UNSUPPORTED, "UNWIND_INFO chain exceeded max depth (%u)",
                       SND_PE_MAX_UNWIND_CHAIN_DEPTH);
}
