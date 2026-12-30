#ifndef SND_INTERNAL_WIN32_API_H
#define SND_INTERNAL_WIN32_API_H

#include <sindri/common/macros.h>
#include <sindri/internal/windows/types.h>

SND_BEGIN_EXTERN_C

#if !defined(SND_USE_WINDOWS_SDK)
VOID WINAPI OutputDebugStringA(const char *output_string);
#endif /* !SND_USE_WINDOWS_SDK */

SND_END_EXTERN_C

#endif /* SND_INTERNAL_WIN32_API_H */
