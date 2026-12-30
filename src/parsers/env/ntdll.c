#include <common/spinlock.h>
#include <sindri/common/memory.h>
#include <sindri/internal/windows/types.h>
#include <sindri/parsers/env/ntdll.h>
#include <sindri/parsers/env/peb.h>
#include <sindri/parsers/env/status.h>
#include <sindri/parsers/pe/exports.h>
#include <sindri/parsers/pe/parser.h>
#include <sindri_hashes.h>

static snd_spinlock_t    g_ntdll_lock       = 0;
static snd_ntdll_entry_t g_peb_ntdll        = {0};
static snd_ntdll_entry_t g_clean_ntdll      = {0};
static ULONG             g_clean_generation = 0;

static snd_status_t init_ntdll_entry(PVOID base, snd_ntdll_entry_t *entry) {
    SND_CHECK_NULL(base, entry);

    snd_buffer_t buf = {.data = base, .size = SND_SYS_DLL_SIZE_DEFAULT};

    snd_pe_parser_t parser = {0};
    SND_TRY(snd_pe_parse(&buf, TRUE, &parser));

    entry->base           = base;
    entry->parser         = parser;
    entry->is_initialized = TRUE;

    return SND_OK;
}

snd_status_t snd_ntdll_get_active_parser(const snd_pe_parser_t **out_parser) {
    SND_CHECK_NULL(out_parser);

    snd_spinlock_acquire(&g_ntdll_lock);
    if (!g_peb_ntdll.is_initialized) {
        PVOID        base = NULL;
        snd_status_t st   = snd_peb_get_module_base_hash(SND_HASH_NTDLL_DLL, &base);
        if (SND_FAILED(st)) {
            snd_spinlock_release(&g_ntdll_lock);
            return st;
        }
        st = init_ntdll_entry(base, &g_peb_ntdll);
        if (SND_FAILED(st)) {
            snd_spinlock_release(&g_ntdll_lock);
            return st;
        }
    }

    *out_parser = &g_peb_ntdll.parser;
    snd_spinlock_release(&g_ntdll_lock);
    return SND_OK;
}

snd_status_t snd_ntdll_get_active_base(PVOID *out_base) {
    SND_CHECK_NULL(out_base);

    const snd_pe_parser_t *parser = NULL;
    SND_TRY(snd_ntdll_get_active_parser(&parser));

    snd_spinlock_acquire(&g_ntdll_lock);
    *out_base = g_peb_ntdll.base;
    snd_spinlock_release(&g_ntdll_lock);
    return SND_OK;
}

snd_status_t snd_ntdll_get_active_export(DWORD func_hash, FARPROC *func_addr_out) {
    const snd_pe_parser_t *parser = NULL;
    SND_TRY(snd_ntdll_get_active_parser(&parser));

    return snd_pe_get_export_address_hash(parser, func_hash, func_addr_out, NULL);
}

snd_status_t snd_ntdll_set_clean(PVOID clean_base) {
    SND_CHECK_NULL(clean_base);

    snd_ntdll_entry_t parsed = {0};
    SND_TRY(init_ntdll_entry(clean_base, &parsed));

    snd_spinlock_acquire(&g_ntdll_lock);
    g_clean_ntdll = parsed;
    g_clean_generation++;
    snd_spinlock_release(&g_ntdll_lock);
    return SND_OK;
}

void snd_ntdll_clear_clean(void) {
    snd_spinlock_acquire(&g_ntdll_lock);
    snd_memzero(&g_clean_ntdll, sizeof(g_clean_ntdll));
    g_clean_generation++;
    snd_spinlock_release(&g_ntdll_lock);
}

ULONG snd_ntdll_get_clean_generation(void) {
    snd_spinlock_acquire(&g_ntdll_lock);
    ULONG gen = g_clean_generation;
    snd_spinlock_release(&g_ntdll_lock);
    return gen;
}

snd_status_t snd_ntdll_snapshot_clean(snd_pe_parser_t *out_parser, ULONG *out_generation) {
    SND_CHECK_NULL(out_parser);

    snd_spinlock_acquire(&g_ntdll_lock);
    if (!g_clean_ntdll.is_initialized) {
        snd_spinlock_release(&g_ntdll_lock);
        return SND_ERR_CTX(SND_STATUS_NTDLL_CLEAN_NOT_INITIALIZED, "Clean NTDLL target is NULL");
    }

    *out_parser = g_clean_ntdll.parser;
    if (out_generation) {
        *out_generation = g_clean_generation;
    }
    snd_spinlock_release(&g_ntdll_lock);
    return SND_OK;
}

snd_status_t snd_ntdll_get_clean_parser(const snd_pe_parser_t **out_parser) {
    SND_CHECK_NULL(out_parser);

    snd_spinlock_acquire(&g_ntdll_lock);
    if (!g_clean_ntdll.is_initialized) {
        snd_spinlock_release(&g_ntdll_lock);
        return SND_ERR_CTX(SND_STATUS_NTDLL_CLEAN_NOT_INITIALIZED, "Clean NTDLL target is NULL");
    }

    *out_parser = &g_clean_ntdll.parser;
    snd_spinlock_release(&g_ntdll_lock);
    return SND_OK;
}

snd_status_t snd_ntdll_get_clean_base(PVOID *out_base) {
    SND_CHECK_NULL(out_base);

    snd_spinlock_acquire(&g_ntdll_lock);
    if (!g_clean_ntdll.is_initialized) {
        snd_spinlock_release(&g_ntdll_lock);
        return SND_ERR_CTX(SND_STATUS_NTDLL_CLEAN_NOT_INITIALIZED, "Clean NTDLL target is NULL");
    }

    *out_base = g_clean_ntdll.base;
    snd_spinlock_release(&g_ntdll_lock);
    return SND_OK;
}

snd_status_t snd_ntdll_get_clean_export(DWORD func_hash, FARPROC *func_addr_out) {
    snd_pe_parser_t parser = {0};
    SND_TRY(snd_ntdll_snapshot_clean(&parser, NULL));

    return snd_pe_get_export_address_hash(&parser, func_hash, func_addr_out, NULL);
}
