#include <sindri/common/hash.h>
#include <sindri/common/memory.h>
#include <sindri/common/string.h>
#include <sindri/internal/windows/pe.h>
#include <sindri/parsers/pe/exports.h>
#include <sindri/parsers/pe/parser.h>
#include <sindri/parsers/pe/status.h>
#include <sindri/parsers/pe/utils.h>
#include <sindri/primitives/os_api.h>

static snd_status_t pe_get_export_address_impl(const snd_pe_parser_t *parser, const char *func_name, DWORD func_hash,
                                               FARPROC *func_addr_out, snd_module_resolver_cb resolver,
                                               BOOL is_hash_mode) {
    SND_CHECK_NULL(parser, func_addr_out);
    if (!is_hash_mode && func_name == NULL) {
        return SND_ERR_CTX(SND_STATUS_INVALID_PARAMETERS_COMBINATION,
                           "func_name parameter is NULL in string lookup mode");
    }
    if (is_hash_mode && func_hash == 0) {
        return SND_ERR_CTX(SND_STATUS_INVALID_PARAMETERS_COMBINATION, "func_hash parameter is 0 in hash lookup mode");
    }

    *func_addr_out = NULL;

    snd_pe_parser_t cur_parser    = *parser;
    const char     *cur_name      = func_name;
    DWORD           cur_hash      = func_hash;
    BOOL            cur_hash_mode = is_hash_mode;
    char            cur_func_buf[SND_MAX_PATH];

    for (int depth = 0; depth <= SND_FWD_MAX_DEPTH; depth++) {
        SND_IMAGE_DATA_DIRECTORY export_dir = {0};
        SND_TRY(snd_pe_get_directory(&cur_parser, SND_IMAGE_DIRECTORY_ENTRY_EXPORT, &export_dir));

        PSND_IMAGE_EXPORT_DIRECTORY exp_dir = (PSND_IMAGE_EXPORT_DIRECTORY)snd_pe_rva_to_ptr(
            &cur_parser, export_dir.VirtualAddress, sizeof(SND_IMAGE_EXPORT_DIRECTORY));
        if (!exp_dir) {
            return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_NULL);
        }
        if (exp_dir->NumberOfFunctions == 0) {
            return SND_ERR(SND_STATUS_EXPORT_TABLE_EMPTY);
        }

        DWORD func_rva          = 0;
        BOOL  is_ordinal_lookup = (!cur_hash_mode && cur_name != NULL && SND_IS_INTRESOURCE(cur_name));

        if (is_ordinal_lookup) {
            ULONG_PTR requested_ordinal = (ULONG_PTR)cur_name;

            if (requested_ordinal == 0 || requested_ordinal > SND_MAX_WORD) {
                return SND_ERR_CTX(SND_STATUS_EXPORT_ORDINAL_INVALID, "Ordinal value out of 16-bit range");
            }

            ULONG_PTR base_ord = exp_dir->Base;
            if (!SND_IN_BOUNDS(requested_ordinal, base_ord, exp_dir->NumberOfFunctions)) {
                return SND_ERR(SND_STATUS_EXPORT_ORDINAL_OUT_OF_RANGE);
            }

            DWORD func_idx = (DWORD)(requested_ordinal - base_ord);
            if (SND_MUL_OVERFLOWS_DWORD(func_idx, sizeof(DWORD))) {
                return SND_ERR(SND_STATUS_EXPORT_ORDINAL_OVERFLOW);
            }

            DWORD func_offset = func_idx * (DWORD)sizeof(DWORD);
            if (SND_ADD_OVERFLOWS_DWORD(exp_dir->AddressOfFunctions, func_offset)) {
                return SND_ERR(SND_STATUS_EXPORT_ORDINAL_OVERFLOW);
            }

            DWORD *p_func_rva =
                (DWORD *)snd_pe_rva_to_ptr(&cur_parser, exp_dir->AddressOfFunctions + func_offset, sizeof(DWORD));
            if (!p_func_rva) {
                return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_INVALID);
            }
            func_rva = *p_func_rva;
        } else {
            for (DWORD i = 0; i < exp_dir->NumberOfNames; i++) {
                if (SND_MUL_OVERFLOWS_DWORD(i, sizeof(DWORD))) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
                }
                DWORD name_offset = i * (DWORD)sizeof(DWORD);
                if (SND_ADD_OVERFLOWS_DWORD(exp_dir->AddressOfNames, name_offset)) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
                }

                DWORD *p_name_rva =
                    (DWORD *)snd_pe_rva_to_ptr(&cur_parser, exp_dir->AddressOfNames + name_offset, sizeof(DWORD));
                if (!p_name_rva) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_INVALID);
                }
                DWORD name_rva = *p_name_rva;

                const char *current_name = (const char *)snd_pe_rva_to_ptr(&cur_parser, name_rva, 1);
                if (!current_name) {
                    continue;
                }

                SIZE_T name_offset_bytes = SND_PTR_DIFF(current_name, cur_parser.source.data);
                SIZE_T max_safe_length   = cur_parser.source.size - name_offset_bytes;

                if (snd_strnlen(current_name, max_safe_length) == max_safe_length) {
                    continue;
                }

                if (!cur_hash_mode) {
                    if (snd_strncmp(current_name, cur_name, max_safe_length) != 0) {
                        continue;
                    }
                } else {
                    if (snd_hash(current_name) != cur_hash) {
                        continue;
                    }
                }

                if (SND_MUL_OVERFLOWS_DWORD(i, sizeof(WORD))) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
                }
                DWORD ord_offset = i * (DWORD)sizeof(WORD);
                if (SND_ADD_OVERFLOWS_DWORD(exp_dir->AddressOfNameOrdinals, ord_offset)) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
                }

                WORD *p_ordinal =
                    (WORD *)snd_pe_rva_to_ptr(&cur_parser, exp_dir->AddressOfNameOrdinals + ord_offset, sizeof(WORD));
                if (!p_ordinal) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_INVALID);
                }
                WORD ordinal = *p_ordinal;

                if (ordinal >= exp_dir->NumberOfFunctions) {
                    return SND_ERR(SND_STATUS_EXPORT_ORDINAL_OUT_OF_RANGE);
                }

                DWORD func_offset = (DWORD)ordinal * (DWORD)sizeof(DWORD);
                if (SND_ADD_OVERFLOWS_DWORD(exp_dir->AddressOfFunctions, func_offset)) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
                }

                DWORD *p_func_rva =
                    (DWORD *)snd_pe_rva_to_ptr(&cur_parser, exp_dir->AddressOfFunctions + func_offset, sizeof(DWORD));
                if (!p_func_rva) {
                    return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_INVALID);
                }
                func_rva = *p_func_rva;
                break;
            }
        }

        if (func_rva == 0) {
            return SND_ERR(SND_STATUS_EXPORT_SYMBOL_MISSING);
        }

        if (!SND_IN_BOUNDS(func_rva, export_dir.VirtualAddress, export_dir.Size)) {
            PVOID final_ptr = snd_pe_rva_to_ptr(&cur_parser, func_rva, 1);
            if (!final_ptr) {
                return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_INVALID);
            }

            *func_addr_out = (FARPROC)final_ptr;
            return SND_OK;
        }

        if (resolver == NULL) {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_UNSUPPORTED,
                               "Export forwarder encountered but no module resolver callback was provided");
        }

        if (depth >= SND_FWD_MAX_DEPTH) {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_EXCEEDED,
                               "Export forwarder loop depth exceeded maximum (%d)", SND_FWD_MAX_DEPTH);
        }

        const char *fwd_str = (const char *)snd_pe_rva_to_ptr(&cur_parser, func_rva, 1);
        if (!fwd_str) {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_INVALID, "Forwarder string RVA outside image bounds");
        }
        if (SND_ADD_OVERFLOWS_DWORD(export_dir.VirtualAddress, export_dir.Size) ||
            func_rva < export_dir.VirtualAddress || func_rva >= export_dir.VirtualAddress + export_dir.Size) {
            return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
        }

        SIZE_T max_fwd       = (SIZE_T)(export_dir.VirtualAddress + export_dir.Size) - (SIZE_T)func_rva;
        SIZE_T fwd_offset    = SND_PTR_DIFF(fwd_str, cur_parser.source.data);
        SIZE_T max_available = cur_parser.source.size - fwd_offset;
        max_fwd              = SND_MIN(max_fwd, max_available);

        SIZE_T fwd_str_len = snd_strnlen(fwd_str, max_fwd);
        if (fwd_str_len >= max_fwd) {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_INVALID, "Forwarder string unterminated or exceeds bounds");
        }

        const char *dot = NULL;
        for (SIZE_T pos = fwd_str_len; pos > 0; pos--) {
            if (fwd_str[pos - 1] == '.') {
                dot = &fwd_str[pos - 1];
                break;
            }
        }
        if (!dot) {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_INVALID, "Forwarder string missing dot delimiter");
        }

        SIZE_T pfx_len = SND_PTR_DIFF(dot, fwd_str);
        if (pfx_len == 0 || dot[1] == '\0') {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_INVALID, "Forwarder string has empty DLL or export name");
        }
        if (pfx_len + 5 >= SND_MAX_PATH) {
            return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_INVALID, "Forwarder DLL name exceeds SND_MAX_PATH");
        }

        char fwd_dll[SND_MAX_PATH] = {0};
        snd_strncpy(fwd_dll, SND_MAX_PATH, fwd_str, pfx_len);
        if (pfx_len < 4 || snd_strnicmp(fwd_dll + pfx_len - 4, ".dll", 4) != 0) {
            snd_strncat(fwd_dll, SND_MAX_PATH, ".dll", 4);
        }

        wchar_t wfwd_dll[SND_MAX_PATH];
        snd_ascii_to_wide(wfwd_dll, SND_MAX_PATH, fwd_dll, SND_MAX_PATH);

        PVOID fwd_base = NULL;
        SND_TRY(resolver(wfwd_dll, &fwd_base));

        snd_buffer_t    fwd_buf    = {.data = fwd_base, .size = SND_SYS_DLL_SIZE_DEFAULT};
        snd_pe_parser_t next_parser = {0};
        SND_TRY(snd_pe_parse(&fwd_buf, TRUE, &next_parser));

        const char *fwd_func    = dot + 1;
        SIZE_T      fwd_rem_len = fwd_str_len - pfx_len - 1;

        cur_parser    = next_parser;
        cur_hash      = 0;
        cur_hash_mode = FALSE;

        if (*fwd_func == '#') {
            uint32_t ord     = 0;
            SIZE_T   ord_len = fwd_rem_len - 1;
            if (ord_len == 0 || !snd_atou32_bounded(fwd_func + 1, ord_len, &ord) || ord == 0 || ord > SND_MAX_WORD) {
                return SND_ERR(SND_STATUS_EXPORT_ORDINAL_INVALID);
            }
            cur_name = (const char *)(ULONG_PTR)ord;
        } else {
            if (fwd_rem_len >= sizeof(cur_func_buf)) {
                return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_INVALID, "Forwarder function name exceeds SND_MAX_PATH");
            }
            snd_strncpy(cur_func_buf, sizeof(cur_func_buf), fwd_func, fwd_rem_len);
            cur_name = cur_func_buf;
        }
    }

    return SND_ERR_CTX(SND_STATUS_EXPORT_FORWARDER_EXCEEDED, "Export forwarder loop depth exceeded maximum (%d)",
                       SND_FWD_MAX_DEPTH);
}

snd_status_t snd_pe_get_export_address(const snd_pe_parser_t *parser, const char *func_name, FARPROC *func_addr_out,
                                       snd_module_resolver_cb resolver) {
    return pe_get_export_address_impl(parser, func_name, 0, func_addr_out, resolver, FALSE);
}

snd_status_t snd_pe_get_export_address_hash(const snd_pe_parser_t *parser, DWORD func_hash, FARPROC *func_addr_out,
                                            snd_module_resolver_cb resolver) {
    return pe_get_export_address_impl(parser, NULL, func_hash, func_addr_out, resolver, TRUE);
}

snd_status_t snd_pe_enumerate_exports(const snd_pe_parser_t *parser, snd_pe_export_enum_cb callback, PVOID user_ctx) {
    SND_CHECK_NULL(parser, callback);

    SND_IMAGE_DATA_DIRECTORY export_dir = {0};
    SND_TRY(snd_pe_get_directory(parser, SND_IMAGE_DIRECTORY_ENTRY_EXPORT, &export_dir));

    PSND_IMAGE_EXPORT_DIRECTORY exp_dir = (PSND_IMAGE_EXPORT_DIRECTORY)snd_pe_rva_to_ptr(
        parser, export_dir.VirtualAddress, sizeof(SND_IMAGE_EXPORT_DIRECTORY));
    if (!exp_dir) {
        return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_NULL);
    }
    if (exp_dir->NumberOfFunctions == 0) {
        return SND_OK;
    }

    if (SND_MUL_OVERFLOWS_SIZET(exp_dir->NumberOfNames, sizeof(DWORD)) ||
        SND_MUL_OVERFLOWS_SIZET(exp_dir->NumberOfFunctions, sizeof(DWORD)) ||
        SND_MUL_OVERFLOWS_SIZET(exp_dir->NumberOfNames, sizeof(WORD))) {
        return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_OVERFLOW);
    }

    DWORD *names = (exp_dir->NumberOfNames > 0)
                       ? (DWORD *)snd_pe_rva_to_ptr(parser, exp_dir->AddressOfNames,
                                                    (SIZE_T)exp_dir->NumberOfNames * sizeof(DWORD))
                       : NULL;
    DWORD *funcs = (DWORD *)snd_pe_rva_to_ptr(parser, exp_dir->AddressOfFunctions,
                                               (SIZE_T)exp_dir->NumberOfFunctions * sizeof(DWORD));
    WORD *ords   = (exp_dir->NumberOfNames > 0)
                       ? (WORD *)snd_pe_rva_to_ptr(parser, exp_dir->AddressOfNameOrdinals,
                                                   (SIZE_T)exp_dir->NumberOfNames * sizeof(WORD))
                       : NULL;

    if (!funcs || (exp_dir->NumberOfNames > 0 && (!names || !ords))) {
        return SND_ERR(SND_STATUS_EXPORT_DIRECTORY_INVALID);
    }

    for (DWORD i = 0; i < exp_dir->NumberOfNames; i++) {
        const char *func_name = (const char *)snd_pe_rva_to_ptr(parser, names[i], 1);
        if (func_name) {
            SIZE_T name_off  = SND_PTR_DIFF(func_name, parser->source.data);
            SIZE_T max_avail = parser->source.size - name_off;
            if (snd_strnlen(func_name, max_avail) == max_avail) {
                func_name = NULL;
            }
        }
        WORD ord_val = ords[i];

        if (ord_val >= exp_dir->NumberOfFunctions) {
            continue;
        }

        DWORD func_rva = funcs[ord_val];
        if (!func_rva || SND_IN_BOUNDS(func_rva, export_dir.VirtualAddress, export_dir.Size)) {
            continue;
        }

        PVOID func_addr = snd_pe_rva_to_ptr(parser, func_rva, 1);
        if (!func_addr) {
            continue;
        }

        if (!callback(func_name, (WORD)(exp_dir->Base + ord_val), func_addr, user_ctx)) {
            break;
        }
    }

    return SND_OK;
}
