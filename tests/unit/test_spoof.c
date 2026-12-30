#define SND_USE_WINDOWS_SDK
#include "test_util.h"

#include <sindri/parsers/env/ntdll.h>
#include <sindri/parsers/pe/unwind.h>
#include <sindri/primitives/mapping.h>
#include <sindri_hashes.h>

static void put_u16(BYTE *buf, SIZE_T off, WORD val) {
    buf[off + 0] = (BYTE)(val & 0xFFu);
    buf[off + 1] = (BYTE)((val >> 8) & 0xFFu);
}

static void put_u32(BYTE *buf, SIZE_T off, DWORD val) {
    buf[off + 0] = (BYTE)(val & 0xFFu);
    buf[off + 1] = (BYTE)((val >> 8) & 0xFFu);
    buf[off + 2] = (BYTE)((val >> 16) & 0xFFu);
    buf[off + 3] = (BYTE)((val >> 24) & 0xFFu);
}

static WORD make_unwind_code(BYTE prolog_off, BYTE op, BYTE info) {
    return (WORD)((DWORD)prolog_off | (((DWORD)op & 0x0Fu) << 8) | (((DWORD)info & 0x0Fu) << 12));
}

static void put_runtime_fn(BYTE *buf, SIZE_T off, DWORD begin_rva, DWORD end_rva, DWORD unwind_rva) {
    put_u32(buf, off + 0, begin_rva);
    put_u32(buf, off + 4, end_rva);
    put_u32(buf, off + 8, unwind_rva);
}

static void test_spoof_abi_layout(void) {
#if defined(_WIN64)
    CHECK_EQ_U32((DWORD)sizeof(snd_spoof_frame_t), 16u);
    CHECK_EQ_U32((DWORD)offsetof(snd_spoof_frame_t, ret_addr), 0u);
    CHECK_EQ_U32((DWORD)offsetof(snd_spoof_frame_t, frame_size), 8u);
    CHECK_EQ_U32((DWORD)offsetof(snd_spoof_chain_t, frame_count), 0u);
    CHECK_EQ_U32((DWORD)offsetof(snd_spoof_chain_t, frames), 8u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, sys_addr), 96u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, spoof_addr), 104u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, spoof_frame_size), 112u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, spoof_chain), 120u);
#else
    CHECK_EQ_U32((DWORD)sizeof(snd_spoof_frame_t), 12u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, sys_addr), 48u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, spoof_addr), 52u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, spoof_frame_size), 56u);
    CHECK_EQ_U32((DWORD)offsetof(snd_syscall_args_t, spoof_chain), 60u);
#endif
}

static void test_unwind_find_runtime_function(void) {
    BYTE                       image[0x2000] = {0};
    SND_IMAGE_DATA_DIRECTORY   exc_dir       = {0};
    SND_IMAGE_RUNTIME_FUNCTION fn            = {0};

    SND_CHECK_STATUS(snd_pe_find_runtime_function(NULL, sizeof(image), &exc_dir, 0x1000, &fn), SND_STATUS_NULL_POINTER);
    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), NULL, 0x1000, &fn), SND_STATUS_NULL_POINTER);
    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1000, NULL), SND_STATUS_NULL_POINTER);

    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1000, &fn),
                     SND_STATUS_DIRECTORY_ENTRY_MISSING);

    exc_dir.VirtualAddress = 0x1F00;
    exc_dir.Size           = 0x200;
    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1000, &fn),
                     SND_STATUS_DIRECTORY_ENTRY_INVALID);

    exc_dir.VirtualAddress = 0x0400;
    exc_dir.Size           = 3u * (DWORD)sizeof(SND_IMAGE_RUNTIME_FUNCTION);
    put_runtime_fn(image, 0x0400 + 0u, 0x1000, 0x1040, 0x1800);
    put_runtime_fn(image, 0x0400 + 12u, 0x1100, 0x1180, 0x1820);
    put_runtime_fn(image, 0x0400 + 24u, 0x1200, 0x1220, 0x1840);

    SND_CHECK_SUCCEEDED(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1000, &fn));
    CHECK_EQ_U32(fn.BeginAddress, 0x1000u);

    SND_CHECK_SUCCEEDED(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x103F, &fn));
    CHECK_EQ_U32(fn.BeginAddress, 0x1000u);

    SND_CHECK_SUCCEEDED(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1140, &fn));
    CHECK_EQ_U32(fn.u.UnwindInfoAddress, 0x1820u);

    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1040, &fn),
                     SND_STATUS_DIRECTORY_ENTRY_MISSING);
    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1080, &fn),
                     SND_STATUS_DIRECTORY_ENTRY_MISSING);
    SND_CHECK_STATUS(snd_pe_find_runtime_function(image, sizeof(image), &exc_dir, 0x1220, &fn),
                     SND_STATUS_DIRECTORY_ENTRY_MISSING);
}

static void test_unwind_basic_and_epilog_opcodes(void) {
    BYTE                       image[0x2000] = {0};
    SND_IMAGE_RUNTIME_FUNCTION fn            = {0x1000, 0x1100, {0x1800}};
    snd_pe_unwind_frame_t      info          = {0};

    /* Version 1, NHANDLER, prolog 14, 17 unwind codes, frame_reg 0 */
    image[0x1800] = 1u;
    image[0x1801] = 14u;
    image[0x1802] = 17u;
    image[0x1803] = 0u;

    /* +8 (PUSH_NONVOL) + 32 (ALLOC_SMALL info=3) + 160 (ALLOC_LARGE info=0, slots=20)
     * + 256 (ALLOC_LARGE info=1) + SAVE_NONVOL(2) + SAVE_XMM128(2) + SAVE_NONVOL_FAR(3) + SAVE_XMM128_FAR(3) */
    put_u16(image, 0x1804 + 0u, make_unwind_code(2, SND_UWOP_PUSH_NONVOL, 3));
    put_u16(image, 0x1804 + 2u, make_unwind_code(6, SND_UWOP_ALLOC_SMALL, 3));
    put_u16(image, 0x1804 + 4u, make_unwind_code(8, SND_UWOP_ALLOC_LARGE, 0));
    put_u16(image, 0x1804 + 6u, 20u);
    put_u16(image, 0x1804 + 8u, make_unwind_code(10, SND_UWOP_ALLOC_LARGE, 1));
    put_u16(image, 0x1804 + 10u, 0x0100u);
    put_u16(image, 0x1804 + 12u, 0x0000u);
    put_u16(image, 0x1804 + 14u, make_unwind_code(11, SND_UWOP_SAVE_NONVOL, 6));
    put_u16(image, 0x1804 + 16u, 1u);
    put_u16(image, 0x1804 + 18u, make_unwind_code(12, SND_UWOP_SAVE_XMM128, 6));
    put_u16(image, 0x1804 + 20u, 2u);
    put_u16(image, 0x1804 + 22u, make_unwind_code(13, SND_UWOP_SAVE_NONVOL_FAR, 7));
    put_u16(image, 0x1804 + 24u, 3u);
    put_u16(image, 0x1804 + 26u, 0u);
    put_u16(image, 0x1804 + 28u, make_unwind_code(14, SND_UWOP_SAVE_XMM128_FAR, 7));
    put_u16(image, 0x1804 + 30u, 4u);
    put_u16(image, 0x1804 + 32u, 0u);

    SND_CHECK_SUCCEEDED(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info));
    CHECK_EQ_U32(info.stack_frame_size, 464u);
    CHECK_EQ_U32(info.prolog_size, 14u);
    CHECK_EQ_U32(info.frame_register, 0u);

    /* Version 2 with UWOP_EPILOG + ALLOC_SMALL (info=2 => 24B + 8B ret = 32B) */
    fn.u.UnwindInfoAddress = 0x1900;
    image[0x1900]            = 2u;
    image[0x1901]            = 4u;
    image[0x1902]            = 3u;
    image[0x1903]            = 0u;
    put_u16(image, 0x1904 + 0u, make_unwind_code(4, SND_UWOP_EPILOG, 1));
    put_u16(image, 0x1904 + 2u, make_unwind_code(0, SND_UWOP_EPILOG, 0));
    put_u16(image, 0x1904 + 4u, make_unwind_code(4, SND_UWOP_ALLOC_SMALL, 2));

    SND_CHECK_SUCCEEDED(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info));
    CHECK_EQ_U32(info.stack_frame_size, 32u);
    CHECK_EQ_U32(info.prolog_size, 4u);

    /* Reject UWOP_EPILOG under Version 1 */
    image[0x1900] = 1u;
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_UNSUPPORTED);
}

static void test_unwind_chaininfo_and_rejections(void) {
    BYTE                       image[0x2000] = {0};
    SND_IMAGE_RUNTIME_FUNCTION fn            = {0x1000, 0x1080, {0x1400}};
    snd_pe_unwind_frame_t      info          = {0};

    /* Primary UNWIND_INFO with CHAININFO and odd CountOfCodes=1 (aligned to 2 slots => chained entry at +8) */
    image[0x1400] = (BYTE)(1u | (SND_UNW_FLAG_CHAININFO << 3));
    image[0x1401] = 8u;
    image[0x1402] = 1u;
    image[0x1403] = 0u;
    put_u16(image, 0x1404, make_unwind_code(2, SND_UWOP_PUSH_NONVOL, 3)); /* +8 */
    put_runtime_fn(image, 0x1408, 0x0900, 0x1000, 0x1500);

    /* Secondary chained UNWIND_INFO: ALLOC_SMALL info=3 => +32; total = 8 + 32 + 8 = 48 */
    image[0x1500] = 1u;
    image[0x1501] = 4u;
    image[0x1502] = 1u;
    image[0x1503] = 0u;
    put_u16(image, 0x1504, make_unwind_code(4, SND_UWOP_ALLOC_SMALL, 3));

    SND_CHECK_SUCCEEDED(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info));
    CHECK_EQ_U32(info.stack_frame_size, 48u);
    CHECK_EQ_U32(info.prolog_size, 8u);
    CHECK_EQ_U32(info.flags, SND_UNW_FLAG_CHAININFO);

    /* Self-loop CHAININFO must hit SND_PE_MAX_UNWIND_CHAIN_DEPTH cap */
    fn.u.UnwindInfoAddress = 0x1600;
    image[0x1600]            = (BYTE)(1u | (SND_UNW_FLAG_CHAININFO << 3));
    image[0x1601]            = 0u;
    image[0x1602]            = 0u;
    image[0x1603]            = 0u;
    put_runtime_fn(image, 0x1604, 0x1000, 0x1080, 0x1600);
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_UNSUPPORTED);

    /* Reject frame_register != 0 */
    fn.u.UnwindInfoAddress = 0x1700;
    image[0x1700]            = 1u;
    image[0x1701]            = 4u;
    image[0x1702]            = 1u;
    image[0x1703]            = 5u; /* RBP frame register */
    put_u16(image, 0x1704, make_unwind_code(4, SND_UWOP_SET_FPREG, 0));
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_UNSUPPORTED);

    /* Reject UWOP_SET_FPREG even if FrameRegister byte is 0 */
    image[0x1703] = 0u;
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_UNSUPPORTED);

    /* Reject UWOP_PUSH_MACHFRAME */
    put_u16(image, 0x1704, make_unwind_code(4, SND_UWOP_PUSH_MACHFRAME, 0));
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_UNSUPPORTED);

    /* Reject misaligned UnwindInfoAddress and truncated UNWIND_INFO */
    fn.u.UnwindInfoAddress = 0x1702;
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_DIRECTORY_ENTRY_INVALID);
    fn.u.UnwindInfoAddress = 0x1FFE;
    SND_CHECK_STATUS(snd_pe_get_unwind_frame_info(image, sizeof(image), &fn, &info), SND_STATUS_DIRECTORY_ENTRY_INVALID);
}

#if defined(_WIN64)
static void test_spoof_rtl_virtual_unwind_roundtrip(void) {
    snd_syscall_entry_t entry = {0};
    entry.dwHash              = SND_HASH_NTCLOSE;
    SND_CHECK_SUCCEEDED(snd_syscall_find_spoof_scan(&entry));

    CHECK(entry.spoofChain.frame_count >= 3u);
    CHECK(entry.spoofChain.frame_count <= SND_SPOOF_MAX_FRAMES);
    CHECK(entry.spoofChain.frames[0].frame_size >= SND_SPOOF_FRAME_MIN_SIZE);
    CHECK_EQ_PTR(entry.pSpoofAddr, entry.spoofChain.frames[0].ret_addr);
    CHECK_EQ_U32(entry.dwSpoofFrameSize, entry.spoofChain.frames[0].frame_size);

    DWORD total_size = 0;
    for (DWORD i = 0; i < entry.spoofChain.frame_count; i++) {
        DWORD fsz = entry.spoofChain.frames[i].frame_size;
        CHECK(entry.spoofChain.frames[i].ret_addr != NULL);
        CHECK(fsz > 0u);
        CHECK((fsz & 0xFu) == 0u);
        CHECK(fsz <= SND_SPOOF_FRAME_MAX_SIZE);
        total_size += fsz;
    }
    CHECK(total_size <= SND_SPOOF_CHAIN_MAX_SIZE);

    static BYTE syn_stack[2048];
    memset(syn_stack, 0, sizeof(syn_stack));

    DWORD cursor = 0;
    for (DWORD i = 0; i < entry.spoofChain.frame_count; i++) {
        DWORD64 ra = (DWORD64)(ULONG_PTR)entry.spoofChain.frames[i].ret_addr;
        memcpy(syn_stack + cursor, &ra, sizeof(ra));
        cursor += entry.spoofChain.frames[i].frame_size;
    }

    CONTEXT ctx = {0};
    ctx.Rip     = (DWORD64)(ULONG_PTR)entry.spoofChain.frames[0].ret_addr;
    ctx.Rsp     = (DWORD64)(ULONG_PTR)(syn_stack + sizeof(DWORD64));

    for (DWORD step = 0; step < entry.spoofChain.frame_count; step++) {
        CHECK(ctx.Rip == (DWORD64)(ULONG_PTR)entry.spoofChain.frames[step].ret_addr);

        DWORD64              image_base = 0;
        UNWIND_HISTORY_TABLE hist       = {0};
        PRUNTIME_FUNCTION    rfn        = RtlLookupFunctionEntry(ctx.Rip, &image_base, &hist);
        CHECK(rfn != NULL);

        DWORD rva = (DWORD)(ctx.Rip - image_base);
        CHECK(rva >= rfn->BeginAddress && rva < rfn->EndAddress);

        PVOID   handler_data      = NULL;
        ULONG64 establisher_frame = 0;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, image_base, ctx.Rip, rfn, &ctx, &handler_data, &establisher_frame, NULL);
    }

    CHECK(ctx.Rip == 0u);
    CHECK(ctx.Rsp == (DWORD64)(ULONG_PTR)(syn_stack + total_size + sizeof(DWORD64)));
}
#endif

static void test_spoof_live_syscall_ntclose(void) {
    PVOID clean_ntdll = NULL;
    SND_CHECK_SUCCEEDED(snd_om_knowndll_map(&snd_map_nt, L"ntdll.dll", &clean_ntdll));
    SND_CHECK_SUCCEEDED(snd_ntdll_set_clean(clean_ntdll));

    snd_syscall_set_resolver(snd_syscall_resolve_ssn_scan);
    snd_syscall_set_invoker(snd_syscall_spoofed_invoke_asm);
    snd_syscall_set_gadget_finder(snd_syscall_find_gadget_scan);
    snd_syscall_set_spoof_finder(snd_syscall_find_spoof_scan);

    for (int i = 0; i < 4; i++) {
        snd_syscall_args_t args      = {0};
        NTSTATUS           nt_status = 0;
        args.arg1                    = NULL;
        SND_CHECK_SUCCEEDED(snd_syscall_invoke(SND_HASH_NTCLOSE, &args, &nt_status));
        CHECK_EQ_U32((DWORD)nt_status, 0xC0000008u); /* STATUS_INVALID_HANDLE */
    }

#if defined(_WIN64)
    /* Verify legacy single-frame fallback path (args.spoof_chain == NULL) */
    snd_syscall_entry_t entry = {0};
    SND_CHECK_SUCCEEDED(snd_syscall_resolve(SND_HASH_NTCLOSE, &entry));
    snd_syscall_args_t fallback_args = {0};
    fallback_args.ssn                = entry.wSystemCall;
    fallback_args.sys_addr           = entry.pSyscallAddr;
    fallback_args.spoof_addr         = entry.pSpoofAddr;
    fallback_args.spoof_frame_size   = entry.dwSpoofFrameSize;
    fallback_args.spoof_chain        = NULL;
    NTSTATUS fallback_nt             = snd_syscall_spoofed_invoke_asm(&fallback_args);
    CHECK_EQ_U32((DWORD)fallback_nt, 0xC0000008u);
#endif

    snd_syscall_set_spoof_finder(NULL);
    snd_syscall_set_gadget_finder(NULL);
    snd_syscall_set_invoker(NULL);
    snd_syscall_set_resolver(NULL);
}

void snd_test_register_spoof(void) {
    snd_test_register("spoof: ABI layout offsets", test_spoof_abi_layout);
    snd_test_register("spoof: unwind find RUNTIME_FUNCTION", test_unwind_find_runtime_function);
    snd_test_register("spoof: unwind basic and epilog opcodes", test_unwind_basic_and_epilog_opcodes);
    snd_test_register("spoof: unwind CHAININFO and rejections", test_unwind_chaininfo_and_rejections);
#if defined(_WIN64)
    snd_test_register("spoof: RtlVirtualUnwind synthetic stack roundtrip", test_spoof_rtl_virtual_unwind_roundtrip);
#endif
    snd_test_register("spoof: live NtClose spoofed invocation", test_spoof_live_syscall_ntclose);
}
