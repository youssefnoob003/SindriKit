#ifndef SND_SRC_PRIMITIVES_PROCESS_NT_COMMON_H
#define SND_SRC_PRIMITIVES_PROCESS_NT_COMMON_H

#include <sindri/common/macros.h>
#include <sindri/common/memory.h>
#include <sindri/common/string.h>
#include <sindri/internal/nt/base.h>
#include <sindri/internal/nt/process.h>
#include <sindri/primitives/status.h>

SND_FORCE_INLINE snd_status_t snd_nt_process_prepare_launch(const wchar_t *image_path, wchar_t *nt_path,
                                                            size_t nt_path_count, SND_UNICODE_STRING *u_win32_path,
                                                            SND_UNICODE_STRING    *u_nt_path,
                                                            SND_PS_CREATE_INFO    *create_info,
                                                            SND_PS_ATTRIBUTE_LIST *attr_list) {
    snd_init_unicode_string(u_win32_path, image_path, snd_wcsnlen(image_path, SND_UNICODE_STRING_MAX_CHARS));

    if (!snd_nt_build_dos_path_w(image_path, nt_path, nt_path_count)) {
        return SND_ERR(SND_STATUS_FILE_INVALID_PATH);
    }

    snd_init_unicode_string(u_nt_path, nt_path, snd_wcsnlen(nt_path, SND_UNICODE_STRING_MAX_CHARS));

    snd_memzero(create_info, sizeof(*create_info));
    create_info->Size  = sizeof(*create_info);
    create_info->State = SND_PS_CREATE_INITIAL_STATE;

    snd_memzero(attr_list, sizeof(*attr_list));
    attr_list->TotalLength                       = sizeof(*attr_list);
    attr_list->Attributes[0].Attribute           = SND_PS_ATTRIBUTE_IMAGE_NAME;
    attr_list->Attributes[0].Size                = u_nt_path->Length;
    attr_list->Attributes[0].ValueUnion.ValuePtr = u_nt_path->Buffer;
    attr_list->Attributes[0].ReturnLength        = NULL;

    return SND_OK;
}

SND_FORCE_INLINE void snd_nt_process_append_unicode(unsigned char **cursor, SND_UNICODE_STRING *dst,
                                                    const SND_UNICODE_STRING *src) {
    if (!src || src->Length == 0 || !src->Buffer) {
        dst->Length        = 0;
        dst->MaximumLength = 0;
        dst->Buffer        = NULL;
        *cursor            = SND_PTR_ADD(*cursor, SND_ALIGN_UP(src ? src->MaximumLength : 0, 8));
        return;
    }

    dst->Length        = src->Length;
    dst->MaximumLength = src->MaximumLength;
    dst->Buffer        = (PWSTR)(*cursor);
    snd_memcpy(*cursor, src->Buffer, src->Length);
    *cursor = SND_PTR_ADD(*cursor, SND_ALIGN_UP(src->MaximumLength, 8));
}

#endif /* SND_SRC_PRIMITIVES_PROCESS_NT_COMMON_H */
