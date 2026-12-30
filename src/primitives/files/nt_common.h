#ifndef SND_SRC_PRIMITIVES_FILES_NT_COMMON_H
#define SND_SRC_PRIMITIVES_FILES_NT_COMMON_H

#include <sindri/common/macros.h>
#include <sindri/common/string.h>
#include <sindri/internal/nt/base.h>
#include <sindri/internal/nt/file.h>
#include <sindri/primitives/status.h>

SND_FORCE_INLINE snd_status_t snd_nt_files_prepare_attrs(const char *path, wchar_t *wide_path, size_t wide_count,
                                                         SND_UNICODE_STRING *name, SND_OBJECT_ATTRIBUTES *attrs) {
    if (!snd_nt_build_dos_path_a(path, wide_path, wide_count)) {
        return SND_ERR(SND_STATUS_FILE_INVALID_PATH);
    }

    snd_init_unicode_string(name, wide_path, snd_wcsnlen(wide_path, wide_count));
    SND_InitializeObjectAttributes(attrs, name, SND_OBJ_CASE_INSENSITIVE, NULL, NULL);
    return SND_OK;
}

SND_FORCE_INLINE snd_status_t snd_nt_files_validate_size(NTSTATUS                             nt_status,
                                                         const SND_FILE_STANDARD_INFORMATION *info, SIZE_T *size_out) {
    if (SND_NT_FAILURE(nt_status)) {
        return SND_ERR_NT(SND_STATUS_FILE_SIZE_QUERY_FAILED, nt_status);
    }
    if (info->EndOfFile.QuadPart <= 0) {
        return SND_ERR(SND_STATUS_FILE_TOO_SMALL);
    }
    if ((ULONGLONG)info->EndOfFile.QuadPart > SND_MAX_DWORD) {
        return SND_ERR(SND_STATUS_FILE_TOO_LARGE);
    }

    *size_out = (SIZE_T)info->EndOfFile.QuadPart;
    return SND_OK;
}

#endif /* SND_SRC_PRIMITIVES_FILES_NT_COMMON_H */
