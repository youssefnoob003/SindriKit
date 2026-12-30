#include <common/spinlock.h>
#include <sindri/common/debug.h>
#include <sindri/common/memory.h>
#include <sindri/internal/windows/types.h>
#include <sindri/parsers/env/ntdll.h>
#include <sindri/primitives/status.h>
#include <sindri/primitives/syscalls.h>
#include <stddef.h>

#if defined(_WIN64)
typedef char snd_spoof_frame_ret_off_ok[(offsetof(snd_spoof_frame_t, ret_addr) == 0) ? 1 : -1];
typedef char snd_spoof_frame_size_off_ok[(offsetof(snd_spoof_frame_t, frame_size) == 8) ? 1 : -1];
typedef char snd_spoof_frame_sizeof_ok[(sizeof(snd_spoof_frame_t) == 16) ? 1 : -1];
typedef char snd_spoof_chain_count_off_ok[(offsetof(snd_spoof_chain_t, frame_count) == 0) ? 1 : -1];
typedef char snd_spoof_chain_frames_off_ok[(offsetof(snd_spoof_chain_t, frames) == 8) ? 1 : -1];
typedef char snd_syscall_args_ssn_off_ok[(offsetof(snd_syscall_args_t, ssn) == 0) ? 1 : -1];
typedef char snd_syscall_args_arg1_off_ok[(offsetof(snd_syscall_args_t, arg1) == 8) ? 1 : -1];
typedef char snd_syscall_args_arg5_off_ok[(offsetof(snd_syscall_args_t, arg5) == 40) ? 1 : -1];
typedef char snd_syscall_args_sys_off_ok[(offsetof(snd_syscall_args_t, sys_addr) == 96) ? 1 : -1];
typedef char snd_syscall_args_spoof_off_ok[(offsetof(snd_syscall_args_t, spoof_addr) == 104) ? 1 : -1];
typedef char snd_syscall_args_fsize_off_ok[(offsetof(snd_syscall_args_t, spoof_frame_size) == 112) ? 1 : -1];
typedef char snd_syscall_args_chain_off_ok[(offsetof(snd_syscall_args_t, spoof_chain) == 120) ? 1 : -1];
#elif defined(_WIN32)
typedef char snd_syscall_args_ssn_off_ok[(offsetof(snd_syscall_args_t, ssn) == 0) ? 1 : -1];
typedef char snd_syscall_args_arg1_off_ok[(offsetof(snd_syscall_args_t, arg1) == 4) ? 1 : -1];
#endif

static snd_spinlock_t g_pipeline_lock = 0;

static snd_syscall_resolver_t g_strategy_chain[SND_MAX_INTERNAL_STRATEGIES] = {SND_SYSCALL_RESOLVER_DEFAULT};
#if SND_USE_DEFAULTS
static int g_strategy_count = 1;
#else
static int g_strategy_count = 0;
#endif

static snd_syscall_invoker_t       g_syscall_invoker       = SND_SYSCALL_INVOKER_DEFAULT;
static snd_syscall_gadget_finder_t g_syscall_gadget_finder = SND_SYSCALL_GADGET_FINDER_DEFAULT;
static snd_syscall_gadget_finder_t g_syscall_spoof_finder  = SND_SYSCALL_SPOOF_FINDER_DEFAULT;

#define SND_SYSCALL_CACHE_CAP 256

static BOOL                g_syscall_cache_enabled = FALSE;
static snd_syscall_entry_t g_syscall_cache[SND_SYSCALL_CACHE_CAP];
static DWORD               g_syscall_cache_count = 0;
static ULONG               g_cached_clean_gen    = 0;
static ULONG               g_pipeline_epoch      = 1;

void snd_syscall_cache_enable(BOOL enabled) {
    snd_spinlock_acquire(&g_pipeline_lock);
    g_syscall_cache_enabled = enabled;
    g_syscall_cache_count   = 0;
    g_pipeline_epoch++;
    snd_spinlock_release(&g_pipeline_lock);
    SND_DEBUG_PRINT("[*] Syscall entry cache %s\n", enabled ? "enabled" : "disabled");
}

void snd_syscall_set_invoker(snd_syscall_invoker_t invoker) {
    snd_spinlock_acquire(&g_pipeline_lock);
    g_syscall_invoker = invoker;
    snd_spinlock_release(&g_pipeline_lock);
}

void snd_syscall_set_gadget_finder(snd_syscall_gadget_finder_t finder) {
    snd_spinlock_acquire(&g_pipeline_lock);
    g_syscall_gadget_finder = finder;
    g_syscall_cache_count   = 0;
    g_pipeline_epoch++;
    snd_spinlock_release(&g_pipeline_lock);
}

void snd_syscall_set_spoof_finder(snd_syscall_gadget_finder_t finder) {
    snd_spinlock_acquire(&g_pipeline_lock);
    g_syscall_spoof_finder = finder;
    g_syscall_cache_count  = 0;
    g_pipeline_epoch++;
    snd_spinlock_release(&g_pipeline_lock);
}

void snd_syscall_set_resolver(snd_syscall_resolver_t resolver) {
    snd_spinlock_acquire(&g_pipeline_lock);
    if (!resolver) {
        g_strategy_chain[0] = NULL;
        g_strategy_count    = 0;
    } else {
        g_strategy_chain[0] = resolver;
        g_strategy_count    = 1;
    }
    g_syscall_cache_count = 0;
    g_pipeline_epoch++;
    snd_spinlock_release(&g_pipeline_lock);
}

snd_status_t snd_syscall_add_resolver(snd_syscall_resolver_t resolver) {
    SND_CHECK_NULL(resolver);
    snd_spinlock_acquire(&g_pipeline_lock);
    if (g_strategy_count < SND_MAX_INTERNAL_STRATEGIES) {
        g_strategy_chain[g_strategy_count++] = resolver;
        g_syscall_cache_count                = 0;
        g_pipeline_epoch++;
        snd_spinlock_release(&g_pipeline_lock);
        return SND_OK;
    }
    snd_spinlock_release(&g_pipeline_lock);

    return SND_ERR_CTX(SND_STATUS_SYSCALL_PIPELINE_EXHAUSTED, "Maximum registered syscall strategies (%d) exceeded",
                       SND_MAX_INTERNAL_STRATEGIES);
}

snd_status_t snd_syscall_resolve(DWORD func_hash, snd_syscall_entry_t *entry_out) {
    SND_CHECK_NULL(entry_out);
    snd_memzero(entry_out, sizeof(*entry_out));

    PVOID clean_ntdll = NULL;
    SND_TRY(snd_ntdll_get_clean_base(&clean_ntdll));

    ULONG clean_gen = snd_ntdll_get_clean_generation();

    snd_syscall_resolver_t      strategies[SND_MAX_INTERNAL_STRATEGIES] = {0};
    int                         strategy_count                          = 0;
    snd_syscall_gadget_finder_t gadget_finder                           = NULL;
    snd_syscall_gadget_finder_t spoof_finder                            = NULL;
    BOOL                        cacheable                               = FALSE;
    ULONG                       snapshot_epoch                          = 0;

    snd_spinlock_acquire(&g_pipeline_lock);

    if ((LONG)(clean_gen - g_cached_clean_gen) > 0) {
        g_syscall_cache_count = 0;
        g_cached_clean_gen    = clean_gen;
        g_pipeline_epoch++;
    }

    if (g_strategy_count == 0) {
        snd_spinlock_release(&g_pipeline_lock);
        return SND_ERR_CTX(SND_STATUS_RESOLVER_NOT_INITIALIZED, "No syscall strategies set");
    }

    spoof_finder = g_syscall_spoof_finder;
    cacheable    = g_syscall_cache_enabled;

    if (cacheable) {
        for (DWORD i = 0; i < g_syscall_cache_count; i++) {
            if (g_syscall_cache[i].dwHash == func_hash) {
                *entry_out = g_syscall_cache[i];
                snd_spinlock_release(&g_pipeline_lock);
                if (spoof_finder != NULL) {
                    SND_TRY(spoof_finder(entry_out));
                }
                SND_DEBUG_PRINT("[*] Syscall entry cache hit: 0x%08X (SSN 0x%X)\n", func_hash, entry_out->wSystemCall);
                return SND_OK;
            }
        }
    }

    strategy_count = g_strategy_count;
    for (int i = 0; i < strategy_count; i++) {
        strategies[i] = g_strategy_chain[i];
    }
    gadget_finder  = g_syscall_gadget_finder;
    snapshot_epoch = g_pipeline_epoch;
    snd_spinlock_release(&g_pipeline_lock);

    for (int i = 0; i < strategy_count; i++) {
        if (!strategies[i]) {
            continue;
        }

        snd_memzero(entry_out, sizeof(*entry_out));
        snd_status_t status = strategies[i](func_hash, entry_out);

        if (SND_SUCCEEDED(status)) {
            entry_out->dwHash = func_hash;

            if (gadget_finder != NULL) {
                status = gadget_finder(entry_out);
            }
            if (SND_SUCCEEDED(status) && spoof_finder != NULL) {
                status = spoof_finder(entry_out);
            }
            if (SND_SUCCEEDED(status) && cacheable) {
                snd_spinlock_acquire(&g_pipeline_lock);
                if (g_syscall_cache_enabled && g_pipeline_epoch == snapshot_epoch &&
                    g_syscall_cache_count < SND_SYSCALL_CACHE_CAP) {
                    BOOL exists = FALSE;
                    for (DWORD c = 0; c < g_syscall_cache_count; c++) {
                        if (g_syscall_cache[c].dwHash == func_hash) {
                            exists = TRUE;
                            break;
                        }
                    }
                    if (!exists) {
                        g_syscall_cache[g_syscall_cache_count++] = *entry_out;
                        SND_DEBUG_PRINT("[*] Syscall entry cache store: 0x%08X (SSN 0x%X)\n", func_hash,
                                        entry_out->wSystemCall);
                    }
                }
                snd_spinlock_release(&g_pipeline_lock);
            }
            return status;
        }
    }

    return SND_ERR_CTX(SND_STATUS_SSN_NOT_FOUND, "func_hash=0x%08X", func_hash);
}

snd_status_t snd_syscall_invoke(DWORD sys_hash, snd_syscall_args_t *args, NTSTATUS *out_nt_status) {
    SND_CHECK_NULL(args, out_nt_status);

    snd_spinlock_acquire(&g_pipeline_lock);
    snd_syscall_invoker_t invoker = g_syscall_invoker;
    snd_spinlock_release(&g_pipeline_lock);

    if (!invoker) {
        return SND_ERR(SND_STATUS_SYSCALL_INVOKER_NOT_INITIALIZED);
    }

    snd_syscall_entry_t entry = {0};
    SND_TRY(snd_syscall_resolve(sys_hash, &entry));

    args->ssn              = entry.wSystemCall;
    args->sys_addr         = entry.pSyscallAddr;
    args->spoof_addr       = entry.pSpoofAddr;
    args->spoof_frame_size = entry.dwSpoofFrameSize;
    args->spoof_chain      = (entry.spoofChain.frame_count > 0) ? &entry.spoofChain : NULL;

    *out_nt_status = invoker(args);
    return SND_OK;
}
