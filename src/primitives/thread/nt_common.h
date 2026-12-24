#ifndef SND_SRC_PRIMITIVES_THREAD_NT_COMMON_H
#define SND_SRC_PRIMITIVES_THREAD_NT_COMMON_H

#include <sindri/common/macros.h>
#include <sindri/common/memory.h>
#include <sindri/internal/windows/context.h>
#include <sindri/internal/windows/types.h>

SND_FORCE_INLINE void snd_nt_thread_prepare_context(SND_NATIVE_CONTEXT *native) {
    snd_memzero(native, sizeof(*native));
    native->ContextFlags = SND_CONTEXT_ARCH_FLAGS;
}

SND_FORCE_INLINE BOOL snd_nt_thread_is_valid_handle(HANDLE handle) {
    return handle != NULL && handle != INVALID_HANDLE_VALUE;
}

#endif /* SND_SRC_PRIMITIVES_THREAD_NT_COMMON_H */
