#ifndef SND_PARSERS_PE_UNWIND_H
#define SND_PARSERS_PE_UNWIND_H

#include <sindri/common/macros.h>
#include <sindri/internal/windows/pe.h>
#include <sindri/internal/windows/types.h>
#include <sindri/status/core.h>

SND_BEGIN_EXTERN_C

#define SND_PE_MAX_UNWIND_CHAIN_DEPTH 8

typedef struct {
    DWORD stack_frame_size; /* Prologue pushes + allocs + 8-byte return slot */
    BYTE  prolog_size;      /* Primary UNWIND_INFO SizeOfProlog */
    BYTE  frame_register;   /* Non-zero if a frame register is used */
    BYTE  flags;            /* Primary UNWIND_INFO flags */
    BYTE  reserved;
} snd_pe_unwind_frame_t;

/**
 * @brief Looks up the `.pdata` `RUNTIME_FUNCTION` entry covering @p rva via binary search.
 * @param image_base Base pointer of the mapped PE image.
 * @param image_size Mapped image size in bytes.
 * @param exc_dir Exception data directory (`SND_IMAGE_DIRECTORY_ENTRY_EXCEPTION`).
 * @param rva Relative virtual address to match (`BeginAddress <= rva < EndAddress`).
 * @param entry_out Receives a copy of the matching runtime function entry.
 * @retval SND_OK On finding a matching runtime function entry.
 * @retval SND_STATUS_NULL_POINTER If any pointer parameter is NULL.
 * @retval SND_STATUS_DIRECTORY_ENTRY_MISSING If the exception directory is empty or missing, or no entry covers @p rva.
 * @retval SND_STATUS_DIRECTORY_ENTRY_INVALID If the exception directory extends past @p image_size.
 */
snd_status_t snd_pe_find_runtime_function(PVOID image_base, SIZE_T image_size, const SND_IMAGE_DATA_DIRECTORY *exc_dir,
                                          DWORD rva, PSND_IMAGE_RUNTIME_FUNCTION entry_out);

/**
 * @brief Computes total stack frame step size (including the 8-byte return slot) for a runtime function.
 *
 * Follows `SND_UNW_FLAG_CHAININFO` up to `SND_PE_MAX_UNWIND_CHAIN_DEPTH` links and rejects
 * frame-pointer (`UWOP_SET_FPREG`) or interrupt (`UWOP_PUSH_MACHFRAME`) frames.
 *
 * @param image_base Base pointer of the mapped PE image.
 * @param image_size Mapped image size in bytes.
 * @param fn Target `SND_IMAGE_RUNTIME_FUNCTION` descriptor.
 * @param info_out Receives the computed unwind frame summary.
 * @retval SND_OK On success.
 * @retval SND_STATUS_NULL_POINTER If any pointer parameter is NULL.
 * @retval SND_STATUS_DIRECTORY_ENTRY_INVALID If unwind data is misaligned, truncated, or overflows bounds.
 * @retval SND_STATUS_UNSUPPORTED If unwind version/opcodes use unsupported features (e.g. `SET_FPREG`) or exceed chain depth.
 */
snd_status_t snd_pe_get_unwind_frame_info(PVOID image_base, SIZE_T image_size, const SND_IMAGE_RUNTIME_FUNCTION *fn,
                                          snd_pe_unwind_frame_t *info_out);

SND_END_EXTERN_C

#endif // SND_PARSERS_PE_UNWIND_H
