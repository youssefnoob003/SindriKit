#ifndef SND_INTERNAL_NT_BASE_H
#define SND_INTERNAL_NT_BASE_H

#include <sindri/common/macros.h>
#include <sindri/common/string.h>
#include <sindri/internal/windows/types.h>

SND_BEGIN_EXTERN_C

/**
 * @brief Macro to check if an NTSTATUS indicates success.
 */
#define SND_NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)

/**
 * @brief Macro to check if an NTSTATUS indicates failure.
 */
#define SND_NT_FAILURE(s) (((NTSTATUS)(s)) < 0)

/**
 * @brief Object attribute flag indicating case-insensitive object names.
 */
#define SND_OBJ_CASE_INSENSITIVE 0x00000040L

/**
 * @brief Address of KUSER_SHARED_DATA->SystemTime.LowPart.
 * Used as a source of entropy that is updated every tick.
 */
#define SND_KUSER_SHARED_DATA_SYSTEM_TIME 0x7FFE0014

/**
 * @brief Maximum character length (excluding NUL) safely representable in a `UNICODE_STRING`.
 */
#define SND_UNICODE_STRING_MAX_CHARS 32766
#define SND_SECTION_MAP_READ         0x0004

/**
 * @brief Represents a Unicode string in the NT environment.
 */
typedef struct _SND_UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} SND_UNICODE_STRING, *PSND_UNICODE_STRING;

typedef struct _SND_LIST_ENTRY {
    struct _SND_LIST_ENTRY *Flink;
    struct _SND_LIST_ENTRY *Blink;
} SND_LIST_ENTRY, *PSND_LIST_ENTRY;

/**
 * @brief Represents object attributes.
 */
typedef struct _SND_OBJECT_ATTRIBUTES {
    ULONG               Length;
    HANDLE              RootDirectory;
    PSND_UNICODE_STRING ObjectName;
    ULONG               Attributes;
    PVOID               SecurityDescriptor;
    PVOID               SecurityQualityOfService;
} SND_OBJECT_ATTRIBUTES, *PSND_OBJECT_ATTRIBUTES;

/**
 * @brief Initializes an SND_OBJECT_ATTRIBUTES structure.
 */
#define SND_InitializeObjectAttributes(p, n, a, r, s)                                                                  \
    do {                                                                                                               \
        SND_OBJECT_ATTRIBUTES *_snd_oa = (p);                                                                          \
        _snd_oa->Length                = sizeof(SND_OBJECT_ATTRIBUTES);                                                \
        _snd_oa->RootDirectory         = (r);                                                                          \
        _snd_oa->Attributes            = (a);                                                                          \
        _snd_oa->ObjectName            = (n);                                                                          \
        _snd_oa->SecurityDescriptor    = (s);                                                                          \
        _snd_oa->SecurityQualityOfService = NULL;                                                                      \
    } while (0)

/**
 * @brief Client ID structure.
 */
typedef struct _SND_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} SND_CLIENT_ID, *PSND_CLIENT_ID;

/**
 * @brief Initializes a UNICODE_STRING structure from a wide string buffer and length.
 */
SND_FORCE_INLINE void snd_init_unicode_string(SND_UNICODE_STRING *us, const wchar_t *buf, size_t char_count) {
    if (us) {
        if (char_count > SND_UNICODE_STRING_MAX_CHARS) {
            char_count = SND_UNICODE_STRING_MAX_CHARS;
        }
        us->Buffer        = (wchar_t *)buf;
        us->Length        = (USHORT)(char_count * sizeof(wchar_t));
        us->MaximumLength = us->Length + (USHORT)sizeof(wchar_t);
    }
}

/**
 * @brief Prefixes an ASCII DOS path with `\\??\\` as a null-terminated wide NT object path.
 */
SND_FORCE_INLINE BOOL snd_nt_build_dos_path_a(const char *path, wchar_t *wide_path, size_t wide_path_count) {
    if (!path || !wide_path || wide_path_count <= 4) {
        return FALSE;
    }

    size_t max_chars = wide_path_count - 4;
    size_t path_len  = snd_strnlen(path, max_chars);
    if (path_len == 0 || path_len >= max_chars) {
        return FALSE;
    }

    wide_path[0] = L'\\';
    wide_path[1] = L'?';
    wide_path[2] = L'?';
    wide_path[3] = L'\\';
    snd_ascii_to_wide(wide_path + 4, max_chars, path, path_len);
    return TRUE;
}

/**
 * @brief Prefixes a wide DOS path with `\\??\\` as a null-terminated wide NT object path.
 */
SND_FORCE_INLINE BOOL snd_nt_build_dos_path_w(const wchar_t *path, wchar_t *wide_path, size_t wide_path_count) {
    if (!path || !wide_path || wide_path_count <= 4) {
        return FALSE;
    }

    size_t max_chars = wide_path_count - 4;
    size_t path_len  = snd_wcsnlen(path, max_chars);
    if (path_len == 0 || path_len >= max_chars) {
        return FALSE;
    }

    wide_path[0] = L'\\';
    wide_path[1] = L'?';
    wide_path[2] = L'?';
    wide_path[3] = L'\\';
    snd_wcsncpy(wide_path + 4, max_chars, path, path_len);
    return TRUE;
}

SND_END_EXTERN_C

#endif // SND_INTERNAL_NT_BASE_H
