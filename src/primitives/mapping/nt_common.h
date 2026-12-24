#ifndef SND_SRC_PRIMITIVES_MAPPING_NT_COMMON_H
#define SND_SRC_PRIMITIVES_MAPPING_NT_COMMON_H

#include <sindri/common/macros.h>
#include <sindri/common/string.h>
#include <sindri/internal/nt/base.h>

SND_FORCE_INLINE void snd_nt_mapping_prepare_attrs(const wchar_t *section_name, SND_UNICODE_STRING *us_name,
                                                   SND_OBJECT_ATTRIBUTES *obj_attr) {
    snd_init_unicode_string(us_name, section_name, snd_wcsnlen(section_name, SND_UNICODE_STRING_MAX_CHARS));
    SND_InitializeObjectAttributes(obj_attr, us_name, SND_OBJ_CASE_INSENSITIVE, NULL, NULL);
}

#endif /* SND_SRC_PRIMITIVES_MAPPING_NT_COMMON_H */
