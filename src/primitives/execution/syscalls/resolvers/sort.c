#include <common/spinlock.h>
#include <sindri/common/hash.h>
#include <sindri/common/memory.h>
#include <sindri/common/string.h>
#include <sindri/internal/windows/types.h>
#include <sindri/parsers/env/ntdll.h>
#include <sindri/parsers/pe/exports.h>
#include <sindri/primitives/status.h>
#include <sindri/primitives/syscalls.h>

typedef struct {
    DWORD hash;
    PVOID address;
} snd_syscall_node_t;

static snd_spinlock_t     g_sort_lock         = 0;
static snd_syscall_node_t g_syscall_table[SND_MAX_SYSCALLS];
static DWORD              g_syscall_count     = 0;
static BOOL               g_table_initialized = FALSE;
static ULONG              g_table_clean_gen   = 0;

static void sort_syscall_table(void) {
    if (g_syscall_count < 2) {
        return;
    }

    BOOL swapped;

    for (DWORD i = 0; i < g_syscall_count - 1; i++) {
        swapped = FALSE;

        for (DWORD j = 0; j < g_syscall_count - i - 1; j++) {
            if (g_syscall_table[j].address > g_syscall_table[j + 1].address) {
                snd_syscall_node_t temp = g_syscall_table[j];
                g_syscall_table[j]      = g_syscall_table[j + 1];
                g_syscall_table[j + 1]  = temp;

                swapped = TRUE;
            }
        }

        if (!swapped) {
            break;
        }
    }
}

static BOOL export_enum_callback(const char *func_name, WORD ordinal, PVOID func_addr, PVOID user_ctx) {
    (void)ordinal;
    BOOL *overflow = (BOOL *)user_ctx;

    if (!func_name) {
        return TRUE;
    }

    if (func_name[0] == 'Z' && func_name[1] == 'w') {
        if (g_syscall_count >= SND_MAX_SYSCALLS) {
            if (overflow) {
                *overflow = TRUE;
            }
            return FALSE;
        }

        SIZE_T name_len = snd_strnlen(func_name, SND_MAX_SYS_NAME_LEN);
        if (name_len >= SND_MAX_SYS_NAME_LEN) {
            return TRUE;
        }

        CHAR normalized_name[SND_MAX_SYS_NAME_LEN];

        normalized_name[0] = 'N';
        normalized_name[1] = 't';

        snd_memcpy(&normalized_name[2], &func_name[2], name_len - 1);

        DWORD hash = snd_hash(normalized_name);

        g_syscall_table[g_syscall_count].hash    = hash;
        g_syscall_table[g_syscall_count].address = func_addr;
        g_syscall_count++;
    }

    return TRUE;
}

static snd_status_t build_syscall_table_locked(const snd_pe_parser_t *parser, ULONG clean_gen) {
    if (g_table_initialized && (LONG)(clean_gen - g_table_clean_gen) <= 0) {
        return SND_OK;
    }

    g_table_initialized = FALSE;
    g_syscall_count     = 0;

    BOOL         overflow = FALSE;
    snd_status_t status   = snd_pe_enumerate_exports(parser, export_enum_callback, &overflow);
    if (SND_FAILED(status)) {
        g_syscall_count = 0;
        return status;
    }
    if (overflow) {
        g_syscall_count = 0;
        return SND_ERR_CTX(SND_STATUS_SYSCALL_TABLE_OVERFLOW, "Zw* export count exceeds SND_MAX_SYSCALLS (%d)",
                           SND_MAX_SYSCALLS);
    }

    sort_syscall_table();
    g_table_clean_gen   = clean_gen;
    g_table_initialized = TRUE;

    return SND_OK;
}

snd_status_t snd_syscall_resolve_ssn_sort(DWORD func_hash, snd_syscall_entry_t *entry_out) {
    SND_CHECK_NULL(entry_out);

    snd_pe_parser_t parser    = {0};
    ULONG           clean_gen = 0;
    SND_TRY(snd_ntdll_snapshot_clean(&parser, &clean_gen));

    snd_spinlock_acquire(&g_sort_lock);

    if (!g_table_initialized || (LONG)(clean_gen - g_table_clean_gen) > 0) {
        snd_status_t build_st = build_syscall_table_locked(&parser, clean_gen);
        if (SND_FAILED(build_st)) {
            snd_spinlock_release(&g_sort_lock);
            return build_st;
        }
    }

    for (DWORD i = 0; i < g_syscall_count; i++) {
        if (g_syscall_table[i].hash == func_hash) {
            entry_out->wSystemCall = (WORD)i;
            snd_spinlock_release(&g_sort_lock);
            return SND_OK;
        }
    }

    snd_spinlock_release(&g_sort_lock);
    return SND_ERR_CTX(SND_STATUS_SSN_NOT_FOUND, "Syscall hash 0x%08X not found in sorted NTDLL table", func_hash);
}
