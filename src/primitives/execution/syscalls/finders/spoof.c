#include <common/spinlock.h>
#include <sindri/common/debug.h>
#include <sindri/common/macros.h>
#include <sindri/common/memory.h>
#include <sindri/common/opcodes.h>
#include <sindri/internal/nt/base.h>
#include <sindri/internal/windows/image.h>
#include <sindri/internal/windows/types.h>
#include <sindri/parsers/env/peb.h>
#include <sindri/parsers/pe/exports.h>
#include <sindri/parsers/pe/parser.h>
#include <sindri/parsers/pe/section.h>
#include <sindri/parsers/pe/unwind.h>
#include <sindri/parsers/pe/utils.h>
#include <sindri/primitives/status.h>
#include <sindri/primitives/syscalls.h>
#include <sindri_hashes.h>

#define SND_SPOOF_POOL_CAPACITY 32

static DWORD mix_spoof_entropy(const snd_syscall_entry_t *entry, ULONG call_seq) {
    DWORD val = entry->dwHash ^ (DWORD)call_seq ^ (DWORD)(ULONG_PTR)entry ^
                *(volatile DWORD *)(ULONG_PTR)SND_KUSER_SHARED_DATA_SYSTEM_TIME;
    val ^= val >> 16;
    val *= 0x85EBCA6Bu;
    val ^= val >> 13;
    val *= 0xC2B2AE35u;
    val ^= val >> 16;
    return val;
}

static DWORD get_exec_section_avail(const snd_pe_parser_t *parser, DWORD rva) {
    if (!parser || !parser->section_head) {
        return 0;
    }

    for (DWORD i = 0; i < parser->sections_count; i++) {
        const SND_IMAGE_SECTION_HEADER *sec      = &parser->section_head[i];
        DWORD                           sec_size = snd_pe_section_loaded_size(sec);
        if ((sec->Characteristics & SND_IMAGE_SCN_MEM_EXECUTE) == 0 || sec_size == 0 ||
            SND_ADD_OVERFLOWS_DWORD(sec->VirtualAddress, sec_size)) {
            continue;
        }
        DWORD sec_end = sec->VirtualAddress + sec_size;
        if (rva >= sec->VirtualAddress && rva < sec_end) {
            return sec_end - rva;
        }
    }

    return 0;
}

#ifdef _WIN64

static BOOL is_range_executable(const snd_pe_parser_t *parser, DWORD rva, DWORD len) {
    if (len == 0 || SND_ADD_OVERFLOWS_DWORD(rva, len)) {
        return FALSE;
    }

    return (get_exec_section_avail(parser, rva) >= len) ? TRUE : FALSE;
}

typedef struct {
    snd_spoof_frame_t frames[SND_SPOOF_POOL_CAPACITY];
    SIZE_T            count;
} snd_spoof_frame_pool_t;

typedef struct {
    PVOID                  kbase_base;
    PVOID                  k32_base;
    PVOID                  ntdll_base;
    snd_spoof_frame_pool_t fixup_pool;
    snd_spoof_frame_pool_t caller_pool;
    snd_spoof_frame_t      anchor_k32;
    snd_spoof_frame_t      anchor_ntdll;
} snd_spoof_cache_t;

static snd_spinlock_t    g_spoof_lock       = 0;
static ULONG             g_spoof_call_count = 0;
static snd_spoof_cache_t g_spoof_cache      = {0};

static snd_status_t parse_mapped_pe64_exc_dir(PVOID mod_base, snd_pe_parser_t *parser_out,
                                              const SND_IMAGE_DATA_DIRECTORY **exc_dir_out) {
    SND_CHECK_NULL(mod_base, parser_out, exc_dir_out);
    *exc_dir_out = NULL;

    snd_buffer_t buf = {(BYTE *)mod_base, SND_SYS_DLL_SIZE_DEFAULT};
    SND_TRY(snd_pe_parse(&buf, TRUE, parser_out));
    if (!parser_out->is_64bit || !parser_out->nt.nt64) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Module is not PE32+");
    }

    const SND_IMAGE_DATA_DIRECTORY *exc_dir =
        &parser_out->nt.nt64->OptionalHeader.DataDirectory[SND_IMAGE_DIRECTORY_ENTRY_EXCEPTION];
    if (exc_dir->VirtualAddress == 0 || exc_dir->Size < sizeof(SND_IMAGE_RUNTIME_FUNCTION)) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Missing PE32+ exception directory");
    }

    *exc_dir_out = exc_dir;
    return SND_OK;
}

static BOOL is_supported_unwind_frame(const SND_IMAGE_RUNTIME_FUNCTION *fn, const snd_pe_unwind_frame_t *info,
                                      DWORD min_frame_size) {
    if (!fn || !info || fn->EndAddress <= fn->BeginAddress) {
        return FALSE;
    }

    DWORD fn_size = fn->EndAddress - fn->BeginAddress;
    if (fn_size > SND_SPOOF_MAX_FUNCTION_SIZE || info->prolog_size >= fn_size) {
        return FALSE;
    }

    return (info->frame_register == 0 && info->stack_frame_size >= min_frame_size &&
            (info->stack_frame_size & 0xFu) == 0 && info->stack_frame_size <= SND_SPOOF_FRAME_MAX_SIZE)
               ? TRUE
               : FALSE;
}

static BOOL find_jmp_reg_gadget(const BYTE *code, SIZE_T code_len, SIZE_T *offset_out) {
    if (!code || !offset_out || code_len < 2) {
        return FALSE;
    }

    SIZE_T limit = SND_MIN(code_len - 1, (SIZE_T)SND_SPOOF_MAX_GADGET_SCAN);
    for (SIZE_T i = 0; i < limit; i++) {
        if (code[i] == SND_OPCODE_MODRM_FF &&
            (code[i + 1] == SND_MODRM_JMP_MEM_RBX || code[i + 1] == SND_MODRM_JMP_MEM_RSI ||
             code[i + 1] == SND_MODRM_JMP_MEM_RDI)) {
            *offset_out = i;
            return TRUE;
        }
    }

    return FALSE;
}

static BOOL find_call_return_site(const snd_pe_parser_t *parser, const SND_IMAGE_DATA_DIRECTORY *exc_dir,
                                  const SND_IMAGE_RUNTIME_FUNCTION *fn, const snd_pe_unwind_frame_t *info,
                                  BOOL allow_reg_call, DWORD *ret_rva_out) {
    if (!parser || !exc_dir || !fn || !info || !ret_rva_out) {
        return FALSE;
    }
    if (fn->EndAddress <= fn->BeginAddress || info->prolog_size >= (fn->EndAddress - fn->BeginAddress)) {
        return FALSE;
    }

    DWORD body_rva = fn->BeginAddress + info->prolog_size;
    DWORD body_len = fn->EndAddress - body_rva;
    if (!is_range_executable(parser, body_rva, body_len)) {
        return FALSE;
    }

    const BYTE *body = (const BYTE *)snd_pe_rva_to_ptr(parser, body_rva, body_len);
    if (!body) {
        return FALSE;
    }

    SIZE_T scan_len = SND_MIN((SIZE_T)body_len, (SIZE_T)SND_SPOOF_MAX_GADGET_SCAN);
    for (SIZE_T i = 0; i < scan_len; i++) {
        /* 1. Direct relative CALL rel32 whose target matches a real .pdata BeginAddress */
        if (body[i] == SND_OPCODE_CALL_REL32 && (i + 5) < (SIZE_T)body_len) {
            INT32 rel32 = 0;
            snd_memcpy(&rel32, body + i + 1, sizeof(rel32));
            LONGLONG target_rva = (LONGLONG)body_rva + (LONGLONG)i + 5 + (LONGLONG)rel32;
            if (target_rva > 0 && target_rva <= 0xFFFFFFFFLL && (SIZE_T)target_rva < parser->source.size) {
                SND_IMAGE_RUNTIME_FUNCTION callee = {0};
                if (SND_SUCCEEDED(snd_pe_find_runtime_function(parser->source.data, parser->source.size, exc_dir,
                                                               (DWORD)target_rva, &callee)) &&
                    callee.BeginAddress == (DWORD)target_rva) {
                    *ret_rva_out = body_rva + (DWORD)i + 5;
                    return TRUE;
                }
            }
        }

        /* 2. RIP-relative indirect IAT CALL qword ptr [rip + rel32] */
        if (body[i] == SND_OPCODE_MODRM_FF && (i + 6) < (SIZE_T)body_len && body[i + 1] == SND_MODRM_CALL_MEM_RIP) {
            INT32 rel32 = 0;
            snd_memcpy(&rel32, body + i + 2, sizeof(rel32));
            LONGLONG iat_rva = (LONGLONG)body_rva + (LONGLONG)i + 6 + (LONGLONG)rel32;
            if (iat_rva > 0 && iat_rva <= 0xFFFFFFFFLL && (iat_rva & 0x7) == 0 &&
                snd_pe_rva_to_ptr(parser, (DWORD)iat_rva, sizeof(PVOID)) != NULL) {
                const SND_IMAGE_DATA_DIRECTORY *iat_dir =
                    &parser->nt.nt64->OptionalHeader.DataDirectory[SND_IMAGE_DIRECTORY_ENTRY_IAT];
                BOOL iat_valid = TRUE;
                if (iat_dir->VirtualAddress != 0 && iat_dir->Size >= sizeof(PVOID)) {
                    DWORD target_iat = (DWORD)iat_rva;
                    iat_valid = (target_iat >= iat_dir->VirtualAddress &&
                                 (target_iat - iat_dir->VirtualAddress) <= (iat_dir->Size - (DWORD)sizeof(PVOID)))
                                    ? TRUE
                                    : FALSE;
                }
                if (iat_valid) {
                    *ret_rva_out = body_rva + (DWORD)i + 6;
                    return TRUE;
                }
            }
        }

        /* 3. Register-indirect CALL reg (used by thread root thunks) */
        if (allow_reg_call && body[i] == SND_OPCODE_MODRM_FF && (i + 2) < (SIZE_T)body_len &&
            body[i + 1] >= SND_MODRM_CALL_REG_MIN && body[i + 1] <= SND_MODRM_CALL_REG_MAX) {
            *ret_rva_out = body_rva + (DWORD)i + 2;
            return TRUE;
        }
    }

    return FALSE;
}

static void collect_parsed_module_frames(const snd_pe_parser_t *parser, const SND_IMAGE_DATA_DIRECTORY *exc_dir,
                                         snd_spoof_frame_pool_t *fixup_pool, snd_spoof_frame_pool_t *caller_pool) {
    if (!parser || !exc_dir || !parser->source.data) {
        return;
    }

    const SND_IMAGE_RUNTIME_FUNCTION *rt_table =
        (const SND_IMAGE_RUNTIME_FUNCTION *)snd_pe_rva_to_ptr(parser, exc_dir->VirtualAddress, exc_dir->Size);
    if (!rt_table) {
        return;
    }

    DWORD count = exc_dir->Size / (DWORD)sizeof(SND_IMAGE_RUNTIME_FUNCTION);
    for (DWORD i = 0; i < count; i++) {
        BOOL need_fixup  = fixup_pool && (fixup_pool->count < SND_SPOOF_POOL_CAPACITY);
        BOOL need_caller = caller_pool && (caller_pool->count < SND_SPOOF_POOL_CAPACITY);
        if (!need_fixup && !need_caller) {
            break;
        }

        const SND_IMAGE_RUNTIME_FUNCTION *fn = &rt_table[i];
        if (fn->EndAddress <= fn->BeginAddress || (fn->EndAddress - fn->BeginAddress) > SND_SPOOF_MAX_FUNCTION_SIZE) {
            continue;
        }

        snd_pe_unwind_frame_t info = {0};
        if (SND_FAILED(snd_pe_get_unwind_frame_info(parser->source.data, parser->source.size, fn, &info)) ||
            !is_supported_unwind_frame(fn, &info, 64u)) {
            continue;
        }

        DWORD body_rva = fn->BeginAddress + info.prolog_size;
        DWORD body_len = fn->EndAddress - body_rva;
        if (!is_range_executable(parser, body_rva, body_len)) {
            continue;
        }

        const BYTE *body = (const BYTE *)snd_pe_rva_to_ptr(parser, body_rva, body_len);
        if (!body) {
            continue;
        }

        if (need_fixup && info.stack_frame_size >= SND_SPOOF_FRAME_MIN_SIZE && body_len > 18) {
            SIZE_T gadget_off = 0;
            if (find_jmp_reg_gadget(body, (SIZE_T)(body_len - 16), &gadget_off)) {
                snd_spoof_frame_t *slot = &fixup_pool->frames[fixup_pool->count++];
                slot->ret_addr          = SND_PTR_ADD(parser->source.data, body_rva + gadget_off);
                slot->frame_size        = info.stack_frame_size;
                slot->reserved          = 0;
                continue;
            }
        }

        if (need_caller && body_len > 22) {
            DWORD call_ret_rva = 0;
            if (find_call_return_site(parser, exc_dir, fn, &info, FALSE, &call_ret_rva) &&
                call_ret_rva <= (fn->EndAddress - 16)) {
                snd_spoof_frame_t *slot = &caller_pool->frames[caller_pool->count++];
                slot->ret_addr          = SND_PTR_ADD(parser->source.data, call_ret_rva);
                slot->frame_size        = info.stack_frame_size;
                slot->reserved          = 0;
            }
        }
    }
}

static snd_status_t resolve_anchor_frame(const snd_pe_parser_t *parser, const SND_IMAGE_DATA_DIRECTORY *exc_dir,
                                         DWORD proc_hash, snd_spoof_frame_t *frame_out) {
    SND_CHECK_NULL(parser, exc_dir, frame_out);

    FARPROC proc_addr = NULL;
    SND_TRY(snd_pe_get_export_address_hash(parser, proc_hash, &proc_addr, NULL));

    ULONG_PTR mod_start = (ULONG_PTR)parser->source.data;
    ULONG_PTR proc_va   = (ULONG_PTR)proc_addr;
    if (!proc_addr || proc_va < mod_start || (proc_va - mod_start) >= parser->source.size) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Anchor export outside module bounds");
    }

    DWORD                      fn_rva = (DWORD)(proc_va - mod_start);
    SND_IMAGE_RUNTIME_FUNCTION fn     = {0};
    SND_TRY(snd_pe_find_runtime_function(parser->source.data, parser->source.size, exc_dir, fn_rva, &fn));

    snd_pe_unwind_frame_t info = {0};
    SND_TRY(snd_pe_get_unwind_frame_info(parser->source.data, parser->source.size, &fn, &info));

    if (!is_supported_unwind_frame(&fn, &info, 16u)) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Unsupported anchor unwind frame");
    }

    DWORD ret_rva = 0;
    if (!find_call_return_site(parser, exc_dir, &fn, &info, FALSE, &ret_rva) &&
        !find_call_return_site(parser, exc_dir, &fn, &info, TRUE, &ret_rva)) {
        ret_rva = fn.BeginAddress + info.prolog_size;
    }

    if (!is_range_executable(parser, ret_rva, 1u)) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Anchor return RVA not executable");
    }

    frame_out->ret_addr   = SND_PTR_ADD(parser->source.data, ret_rva);
    frame_out->frame_size = info.stack_frame_size;
    frame_out->reserved   = 0;
    return SND_OK;
}

static BOOL is_cache_valid_locked(PVOID kbase_base, PVOID k32_base, PVOID ntdll_base) {
    return (g_spoof_cache.kbase_base == kbase_base && g_spoof_cache.k32_base == k32_base &&
            g_spoof_cache.ntdll_base == ntdll_base && g_spoof_cache.fixup_pool.count > 0 &&
            g_spoof_cache.anchor_k32.ret_addr != NULL && g_spoof_cache.anchor_ntdll.ret_addr != NULL)
               ? TRUE
               : FALSE;
}

static snd_status_t build_spoof_cache(PVOID kbase_base, PVOID k32_base, PVOID ntdll_base,
                                      snd_spoof_cache_t *cache_out) {
    SND_CHECK_NULL(k32_base, ntdll_base, cache_out);
    snd_memzero(cache_out, sizeof(*cache_out));

    snd_pe_parser_t                 k32_parser  = {0};
    const SND_IMAGE_DATA_DIRECTORY *k32_exc_dir = NULL;
    SND_TRY(parse_mapped_pe64_exc_dir(k32_base, &k32_parser, &k32_exc_dir));
    SND_TRY(resolve_anchor_frame(&k32_parser, k32_exc_dir, SND_HASH_BASETHREADINITTHUNK, &cache_out->anchor_k32));

    snd_pe_parser_t                 ntdll_parser  = {0};
    const SND_IMAGE_DATA_DIRECTORY *ntdll_exc_dir = NULL;
    SND_TRY(parse_mapped_pe64_exc_dir(ntdll_base, &ntdll_parser, &ntdll_exc_dir));
    SND_TRY(resolve_anchor_frame(&ntdll_parser, ntdll_exc_dir, SND_HASH_RTLUSERTHREADSTART, &cache_out->anchor_ntdll));

    if (kbase_base) {
        snd_pe_parser_t                 kbase_parser  = {0};
        const SND_IMAGE_DATA_DIRECTORY *kbase_exc_dir = NULL;
        if (SND_SUCCEEDED(parse_mapped_pe64_exc_dir(kbase_base, &kbase_parser, &kbase_exc_dir))) {
            collect_parsed_module_frames(&kbase_parser, kbase_exc_dir, &cache_out->fixup_pool, &cache_out->caller_pool);
        }
    }

    if (cache_out->fixup_pool.count < SND_SPOOF_POOL_CAPACITY ||
        cache_out->caller_pool.count < SND_SPOOF_POOL_CAPACITY) {
        collect_parsed_module_frames(&k32_parser, k32_exc_dir, &cache_out->fixup_pool, &cache_out->caller_pool);
    }

    if (cache_out->fixup_pool.count == 0) {
        collect_parsed_module_frames(&ntdll_parser, ntdll_exc_dir, &cache_out->fixup_pool, NULL);
    }

    if (cache_out->fixup_pool.count == 0) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "No valid JMP [reg] unwind frame found");
    }

    cache_out->kbase_base = kbase_base;
    cache_out->k32_base   = k32_base;
    cache_out->ntdll_base = ntdll_base;
    return SND_OK;
}

snd_status_t snd_syscall_find_spoof_scan(snd_syscall_entry_t *entry) {
    SND_CHECK_NULL(entry);

    PVOID kbase_base = NULL;
    PVOID k32_base   = NULL;
    PVOID ntdll_base = NULL;

    if (SND_FAILED(snd_peb_get_module_base_hash(SND_HASH_KERNELBASE_DLL, &kbase_base))) {
        kbase_base = NULL;
    }
    SND_TRY(snd_peb_get_module_base_hash(SND_HASH_KERNEL32_DLL, &k32_base));
    SND_TRY(snd_peb_get_module_base_hash(SND_HASH_NTDLL_DLL, &ntdll_base));

    snd_spinlock_acquire(&g_spoof_lock);
    BOOL cache_ready = is_cache_valid_locked(kbase_base, k32_base, ntdll_base);
    snd_spinlock_release(&g_spoof_lock);

    if (!cache_ready) {
        snd_spoof_cache_t local_cache;
        SND_TRY(build_spoof_cache(kbase_base, k32_base, ntdll_base, &local_cache));

        snd_spinlock_acquire(&g_spoof_lock);
        if (!is_cache_valid_locked(kbase_base, k32_base, ntdll_base)) {
            snd_memcpy(&g_spoof_cache, &local_cache, sizeof(g_spoof_cache));
        }
        snd_spinlock_release(&g_spoof_lock);
    }

    snd_spinlock_acquire(&g_spoof_lock);
    if (!is_cache_valid_locked(kbase_base, k32_base, ntdll_base)) {
        snd_spinlock_release(&g_spoof_lock);
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Spoof cache not populated");
    }

    ULONG seq     = ++g_spoof_call_count;
    DWORD entropy = mix_spoof_entropy(entry, seq);

    SIZE_T            fixup_idx  = (SIZE_T)(entropy % (DWORD)g_spoof_cache.fixup_pool.count);
    snd_spoof_frame_t fixup      = g_spoof_cache.fixup_pool.frames[fixup_idx];
    DWORD             anchor_sum = g_spoof_cache.anchor_k32.frame_size + g_spoof_cache.anchor_ntdll.frame_size;

    if (anchor_sum > SND_SPOOF_CHAIN_MAX_SIZE) {
        snd_spinlock_release(&g_spoof_lock);
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Spoof anchors exceed stack frame budget");
    }

    if (fixup.frame_size > (SND_SPOOF_CHAIN_MAX_SIZE - anchor_sum)) {
        BOOL found_smaller = FALSE;
        for (SIZE_T i = 0; i < g_spoof_cache.fixup_pool.count; i++) {
            const snd_spoof_frame_t *cand =
                &g_spoof_cache.fixup_pool.frames[(fixup_idx + i) % g_spoof_cache.fixup_pool.count];
            if (cand->frame_size <= (SND_SPOOF_CHAIN_MAX_SIZE - anchor_sum)) {
                fixup         = *cand;
                found_smaller = TRUE;
                break;
            }
        }
        if (!found_smaller) {
            snd_spinlock_release(&g_spoof_lock);
            return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Spoof chain exceeds stack frame budget");
        }
    }

    DWORD remaining_budget = SND_SPOOF_CHAIN_MAX_SIZE - (fixup.frame_size + anchor_sum);

    snd_spoof_frame_t caller     = {0};
    BOOL              has_caller = FALSE;
    if (g_spoof_cache.caller_pool.count > 0) {
        SIZE_T start_idx = (SIZE_T)((entropy >> 8) % (DWORD)g_spoof_cache.caller_pool.count);
        for (SIZE_T i = 0; i < g_spoof_cache.caller_pool.count; i++) {
            const snd_spoof_frame_t *cand =
                &g_spoof_cache.caller_pool.frames[(start_idx + i) % g_spoof_cache.caller_pool.count];
            if (cand->frame_size <= remaining_budget) {
                caller     = *cand;
                has_caller = TRUE;
                break;
            }
        }
    }

    snd_spoof_chain_t chain = {0};
    chain.frames[0]         = fixup;
    if (has_caller) {
        chain.frames[1]   = caller;
        chain.frames[2]   = g_spoof_cache.anchor_k32;
        chain.frames[3]   = g_spoof_cache.anchor_ntdll;
        chain.frame_count = 4;
    } else {
        chain.frames[1]   = g_spoof_cache.anchor_k32;
        chain.frames[2]   = g_spoof_cache.anchor_ntdll;
        chain.frame_count = 3;
    }

    snd_spinlock_release(&g_spoof_lock);

    entry->spoofChain       = chain;
    entry->pSpoofAddr       = chain.frames[0].ret_addr;
    entry->dwSpoofFrameSize = chain.frames[0].frame_size;
    return SND_OK;
}

#else /* _WIN32 (x86 single-frame RET fallback) */

static snd_spinlock_t g_x86_spoof_lock                       = 0;
static ULONG          g_x86_call_count                       = 0;
static PVOID          g_x86_k32_base                         = NULL;
static PVOID          g_x86_gadgets[SND_SPOOF_POOL_CAPACITY] = {0};
static SIZE_T         g_x86_gadget_count                     = 0;

snd_status_t snd_syscall_find_spoof_scan(snd_syscall_entry_t *entry) {
    SND_CHECK_NULL(entry);

    PVOID k32_base = NULL;
    SND_TRY(snd_peb_get_module_base_hash(SND_HASH_KERNEL32_DLL, &k32_base));

    snd_spinlock_acquire(&g_x86_spoof_lock);
    BOOL need_rebuild = (g_x86_k32_base != k32_base || g_x86_gadget_count == 0);
    snd_spinlock_release(&g_x86_spoof_lock);

    if (need_rebuild) {
        snd_buffer_t    buf    = {(BYTE *)k32_base, SND_SYS_DLL_SIZE_DEFAULT};
        snd_pe_parser_t parser = {0};
        SND_TRY(snd_pe_parse(&buf, TRUE, &parser));

        FARPROC fn_addr = NULL;
        SND_TRY(snd_pe_get_export_address_hash(&parser, SND_HASH_BASETHREADINITTHUNK, &fn_addr, NULL));

        ULONG_PTR mod_start = (ULONG_PTR)k32_base;
        ULONG_PTR fn_va     = (ULONG_PTR)fn_addr;
        if (!fn_addr || fn_va < mod_start || (fn_va - mod_start) >= parser.source.size) {
            return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "BaseThreadInitThunk outside kernel32 bounds");
        }

        DWORD  fn_rva = (DWORD)(fn_va - mod_start);
        SIZE_T avail  = SND_MIN((SIZE_T)get_exec_section_avail(&parser, fn_rva), (SIZE_T)SND_SPOOF_MAX_GADGET_SCAN);
        if (avail == 0) {
            return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND,
                               "BaseThreadInitThunk outside executable section in kernel32");
        }

        const BYTE *code = (const BYTE *)fn_va;

        PVOID  local_pool[SND_SPOOF_POOL_CAPACITY] = {0};
        SIZE_T local_count                         = 0;
        for (SIZE_T i = 0; i < avail && local_count < SND_SPOOF_POOL_CAPACITY; i++) {
            if (code[i] == SND_OPCODE_RET) {
                local_pool[local_count++] = (PVOID)(ULONG_PTR)(code + i);
            }
        }

        if (local_count == 0) {
            return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "No RET gadget found in kernel32");
        }

        snd_spinlock_acquire(&g_x86_spoof_lock);
        if (g_x86_k32_base != k32_base || g_x86_gadget_count == 0) {
            snd_memcpy(g_x86_gadgets, local_pool, local_count * sizeof(PVOID));
            g_x86_gadget_count = local_count;
            g_x86_k32_base     = k32_base;
        }
        snd_spinlock_release(&g_x86_spoof_lock);
    }

    snd_spinlock_acquire(&g_x86_spoof_lock);
    ULONG  seq    = ++g_x86_call_count;
    SIZE_T idx    = (g_x86_gadget_count > 0) ? (SIZE_T)(mix_spoof_entropy(entry, seq) % (DWORD)g_x86_gadget_count) : 0;
    PVOID  gadget = g_x86_gadgets[idx];
    snd_spinlock_release(&g_x86_spoof_lock);

    if (!gadget) {
        return SND_ERR_CTX(SND_STATUS_SPOOF_GADGET_NOT_FOUND, "Spoof gadget pool empty");
    }

    snd_memzero(&entry->spoofChain, sizeof(entry->spoofChain));
    entry->pSpoofAddr       = gadget;
    entry->dwSpoofFrameSize = 0;
    return SND_OK;
}

#endif
