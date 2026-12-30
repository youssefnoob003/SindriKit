#include "nt_common.h"

#include <sindri/common/memory.h>
#include <sindri/common/string.h>
#include <sindri/internal/nt/base.h>
#include <sindri/internal/nt/peb.h>
#include <sindri/internal/nt/process.h>
#include <sindri/internal/windows/constants.h>
#include <sindri/parsers/env/peb.h>
#include <sindri/primitives/process.h>
#include <sindri/primitives/status.h>
#include <sindri/primitives/syscalls.h>
#include <sindri_hashes.h>

static SND_UNICODE_STRING sys_resolve_parent_unicode(const SND_RTL_USER_PROCESS_PARAMETERS_FULL *parent_params,
                                                     SND_UNICODE_STRING                          field) {
    if ((parent_params->Flags & 1) != 0) {
        return field;
    }

    if (field.Buffer && field.Length > 0 && (ULONG_PTR)field.Buffer < parent_params->MaximumLength) {
        field.Buffer = (PWSTR)SND_PTR_ADD(parent_params, (ULONG_PTR)field.Buffer);
        return field;
    }

    SND_UNICODE_STRING empty = {0};
    return empty;
}

static snd_status_t WINAPI sys_create_process_params(const void *win32_path_unicode, const wchar_t *cmd_line,
                                                     PVOID *out_params) {
    const SND_UNICODE_STRING *win32_path = (const SND_UNICODE_STRING *)win32_path_unicode;
    SND_CHECK_NULL(win32_path, out_params);
    *out_params = NULL;

    PSND_PEB peb = snd_peb_get_local();
    if (!peb) {
        return SND_ERR(SND_STATUS_PEB_LOCAL_NOT_FOUND);
    }

    PSND_RTL_USER_PROCESS_PARAMETERS base_params = NULL;
    SND_TRY(snd_env_get_process_params(peb, &base_params));
    PSND_RTL_USER_PROCESS_PARAMETERS_FULL parent_params = (PSND_RTL_USER_PROCESS_PARAMETERS_FULL)base_params;

    PWSTR  env       = (PWSTR)parent_params->Environment;
    size_t env_bytes = snd_wcsn_env_size(env, 262144);

    SND_UNICODE_STRING parent_cur_dir =
        sys_resolve_parent_unicode(parent_params, parent_params->CurrentDirectory.DosPath);
    SND_UNICODE_STRING parent_dll_path     = sys_resolve_parent_unicode(parent_params, parent_params->DllPath);
    SND_UNICODE_STRING parent_desktop_info = sys_resolve_parent_unicode(parent_params, parent_params->DesktopInfo);
    SND_UNICODE_STRING parent_window_title = sys_resolve_parent_unicode(parent_params, parent_params->WindowTitle);

    SND_UNICODE_STRING u_cmd = {0};
    if (cmd_line) {
        size_t len_chars    = snd_wcsnlen(cmd_line, SND_UNICODE_STRING_MAX_CHARS);
        u_cmd.Length        = (USHORT)(len_chars * sizeof(wchar_t));
        u_cmd.MaximumLength = u_cmd.Length + sizeof(wchar_t);
        u_cmd.Buffer        = (PWSTR)cmd_line;
    } else {
        u_cmd = *win32_path;
    }

    SIZE_T header_size = sizeof(SND_RTL_USER_PROCESS_PARAMETERS_FULL);
    SIZE_T total_size  = header_size + SND_ALIGN_UP(win32_path->MaximumLength, 8) +
                         SND_ALIGN_UP(u_cmd.MaximumLength, 8) + SND_ALIGN_UP(parent_cur_dir.MaximumLength, 8) +
                         SND_ALIGN_UP(parent_dll_path.MaximumLength, 8) +
                         SND_ALIGN_UP(parent_desktop_info.MaximumLength, 8) +
                         SND_ALIGN_UP(parent_window_title.MaximumLength, 8) + SND_ALIGN_UP(env_bytes, 8);

    PVOID  params_base = NULL;
    SIZE_T alloc_size  = total_size;

    snd_syscall_args_t alloc_args = {.arg1 = (HANDLE)(LONG_PTR)SND_CURRENT_PROCESS,
                                     .arg2 = &params_base,
                                     .arg3 = 0,
                                     .arg4 = &alloc_size,
                                     .arg5 = (PVOID)(ULONG_PTR)(SND_MEM_COMMIT | SND_MEM_RESERVE),
                                     .arg6 = (PVOID)(ULONG_PTR)SND_PAGE_READWRITE};
    NTSTATUS           nt_status  = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTALLOCATEVIRTUALMEMORY, &alloc_args, &nt_status));
    if (SND_NT_FAILURE(nt_status)) {
        return SND_ERR_NT(SND_STATUS_PROCESS_CREATE_PARAMS_FAILED, nt_status);
    }
    snd_memzero(params_base, alloc_size);

    PSND_RTL_USER_PROCESS_PARAMETERS_FULL params = (PSND_RTL_USER_PROCESS_PARAMETERS_FULL)params_base;
    params->MaximumLength                        = (ULONG)total_size;
    params->Length                               = (ULONG)total_size;
    params->Flags                                = 1; // RTL_USER_PROC_PARAMS_NORMALIZED

    params->ConsoleHandle   = NULL;
    params->ConsoleFlags    = 0;
    params->StandardInput   = NULL;
    params->StandardOutput  = NULL;
    params->StandardError   = NULL;
    params->WindowFlags     = parent_params->WindowFlags;
    params->ShowWindowFlags = parent_params->ShowWindowFlags;

    unsigned char *cursor = SND_PTR_ADD(params_base, header_size);

    snd_nt_process_append_unicode(&cursor, &params->ImagePathName, win32_path);
    snd_nt_process_append_unicode(&cursor, &params->CommandLine, &u_cmd);
    params->CurrentDirectory.Handle = NULL;
    snd_nt_process_append_unicode(&cursor, &params->CurrentDirectory.DosPath, &parent_cur_dir);
    snd_nt_process_append_unicode(&cursor, &params->DllPath, &parent_dll_path);
    snd_nt_process_append_unicode(&cursor, &params->DesktopInfo, &parent_desktop_info);
    snd_nt_process_append_unicode(&cursor, &params->WindowTitle, &parent_window_title);

    if (env_bytes > 0 && env) {
        params->Environment = cursor;
        snd_memcpy(cursor, env, env_bytes);
        *(ULONG_PTR *)SND_PTR_ADD(params, SND_ENVSIZE_OFFSET) = env_bytes;
    }

    *out_params = params_base;
    return SND_OK;
}

static snd_status_t WINAPI sys_create_process(const snd_process_api_t *api, const wchar_t *image_path,
                                              const wchar_t *command_line, HANDLE *out_process, HANDLE *out_thread) {
    SND_CHECK_NULL(out_process, out_thread, image_path);
    *out_process = NULL;
    *out_thread  = NULL;

    wchar_t               nt_path[SND_MAX_PATH] = {0};
    SND_UNICODE_STRING    u_win32_path          = {0};
    SND_UNICODE_STRING    u_nt_path             = {0};
    SND_PS_CREATE_INFO    create_info;
    SND_PS_ATTRIBUTE_LIST attr_list;
    SND_TRY(snd_nt_process_prepare_launch(image_path, nt_path, SND_MAX_PATH, &u_win32_path, &u_nt_path, &create_info,
                                          &attr_list));

    PVOID process_params = NULL;
    if (api && api->create_process_params) {
        SND_TRY(api->create_process_params(&u_win32_path, command_line, &process_params));
    }

    snd_syscall_args_t args = {.arg1  = out_process,
                               .arg2  = out_thread,
                               .arg3  = (PVOID)(ULONG_PTR)SND_PROCESS_ALL_ACCESS,
                               .arg4  = (PVOID)(ULONG_PTR)SND_THREAD_ALL_ACCESS,
                               .arg5  = NULL,
                               .arg6  = NULL,
                               .arg7  = (PVOID)(ULONG_PTR)0,
                               .arg8  = (PVOID)(ULONG_PTR)SND_THREAD_CREATE_FLAGS_CREATE_SUSPENDED,
                               .arg9  = process_params,
                               .arg10 = &create_info,
                               .arg11 = &attr_list};

    NTSTATUS     nt_status = 0;
    snd_status_t status    = snd_syscall_invoke(SND_HASH_NTCREATEUSERPROCESS, &args, &nt_status);

    if (api && api->free_process_params && process_params) {
        api->free_process_params(process_params);
    }

    SND_TRY(status);
    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_CREATE_FAILED, nt_status);
}

static snd_status_t WINAPI sys_free_process_params(PVOID params) {
    if (!params) {
        return SND_OK;
    }

    PVOID  base        = params;
    SIZE_T region_size = 0;

    snd_syscall_args_t free_args = {.arg1 = (HANDLE)(LONG_PTR)SND_CURRENT_PROCESS,
                                    .arg2 = &base,
                                    .arg3 = &region_size,
                                    .arg4 = (PVOID)(ULONG_PTR)SND_MEM_RELEASE};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTFREEVIRTUALMEMORY, &free_args, &nt_status));

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_FREE_PARAMS_FAILED, nt_status);
}

static snd_status_t WINAPI sys_open_process(DWORD pid, DWORD desired_access, HANDLE *out_process) {
    SND_CHECK_NULL(out_process);
    *out_process = NULL;

    SND_CLIENT_ID         cid = {.UniqueProcess = (HANDLE)(ULONG_PTR)pid};
    SND_OBJECT_ATTRIBUTES oa  = {0};
    SND_InitializeObjectAttributes(&oa, NULL, 0, NULL, NULL);

    snd_syscall_args_t args = {
        .arg1 = out_process, .arg2 = (PVOID)(ULONG_PTR)desired_access, .arg3 = &oa, .arg4 = &cid};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTOPENPROCESS, &args, &nt_status));

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_OPEN_FAILED, nt_status);
}

static snd_status_t WINAPI sys_alloc_remote(HANDLE process, SIZE_T size, DWORD allocation_type, DWORD protect,
                                            PVOID *out_address) {
    SND_CHECK_NULL(process, out_address);
    *out_address = NULL;

    PVOID  local_base = NULL;
    SIZE_T local_size = size;

    snd_syscall_args_t args = {.arg1 = process,
                               .arg2 = &local_base,
                               .arg3 = 0,
                               .arg4 = &local_size,
                               .arg5 = (PVOID)(ULONG_PTR)allocation_type,
                               .arg6 = (PVOID)(ULONG_PTR)protect};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTALLOCATEVIRTUALMEMORY, &args, &nt_status));

    if (SND_NT_FAILURE(nt_status)) {
        return SND_ERR_NT(SND_STATUS_PROCESS_REMOTE_ALLOC_FAILED, nt_status);
    }

    *out_address = local_base;
    return SND_OK;
}

static snd_status_t WINAPI sys_free_remote(HANDLE process, PVOID base_address, SIZE_T size, DWORD free_type) {
    SND_CHECK_NULL(process, base_address);

    PVOID              address     = base_address;
    SIZE_T             region_size = (free_type == SND_MEM_RELEASE) ? 0 : size;
    snd_syscall_args_t args        = {
        .arg1 = process, .arg2 = &address, .arg3 = &region_size, .arg4 = (PVOID)(ULONG_PTR)free_type};
    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTFREEVIRTUALMEMORY, &args, &nt_status));

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_REMOTE_FREE_FAILED, nt_status);
}

static snd_status_t WINAPI sys_write_remote(HANDLE process, PVOID base_address, const void *buffer, SIZE_T size,
                                            SIZE_T *bytes_written) {
    SND_CHECK_NULL(process, base_address, buffer);

    SIZE_T written = 0;

    snd_syscall_args_t args = {
        .arg1 = process, .arg2 = base_address, .arg3 = (PVOID)buffer, .arg4 = (PVOID)size, .arg5 = &written};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTWRITEVIRTUALMEMORY, &args, &nt_status));

    if (bytes_written) {
        *bytes_written = written;
    }

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_REMOTE_WRITE_FAILED, nt_status);
}

static snd_status_t WINAPI sys_protect_remote(HANDLE process, PVOID base_address, SIZE_T size, DWORD new_protect,
                                              DWORD *old_protect) {
    SND_CHECK_NULL(process, base_address);

    PVOID  addr       = base_address;
    SIZE_T regionSize = size;
    ULONG  oldProt    = 0;

    snd_syscall_args_t args = {
        .arg1 = process, .arg2 = &addr, .arg3 = &regionSize, .arg4 = (PVOID)(ULONG_PTR)new_protect, .arg5 = &oldProt};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTPROTECTVIRTUALMEMORY, &args, &nt_status));

    if (old_protect) {
        *old_protect = oldProt;
    }

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_REMOTE_PROTECT_FAILED, nt_status);
}

static snd_status_t WINAPI sys_create_remote_thread(HANDLE process, PVOID start_address, PVOID parameter,
                                                    HANDLE *out_thread) {
    SND_CHECK_NULL(out_thread, process, start_address);
    *out_thread = NULL;

    snd_syscall_args_t args = {.arg1 = out_thread,
                               .arg2 = (PVOID)(ULONG_PTR)SND_THREAD_ALL_ACCESS,
                               .arg3 = NULL,
                               .arg4 = process,
                               .arg5 = start_address,
                               .arg6 = parameter};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTCREATETHREADEX, &args, &nt_status));

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_THREAD_REMOTE_CREATE_FAILED, nt_status);
}

static snd_status_t WINAPI sys_terminate_process(HANDLE process, UINT exit_code) {
    SND_CHECK_NULL(process);

    snd_syscall_args_t args      = {.arg1 = process, .arg2 = (PVOID)(ULONG_PTR)exit_code};
    NTSTATUS           nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTTERMINATEPROCESS, &args, &nt_status));

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_PROCESS_TERMINATE_FAILED, nt_status);
}

static snd_status_t WINAPI sys_close_handle(HANDLE handle) {
    if (!handle || handle == INVALID_HANDLE_VALUE) {
        return SND_OK;
    }

    snd_syscall_args_t args = {.arg1 = handle};

    NTSTATUS nt_status = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTCLOSE, &args, &nt_status));

    return SND_NT_SUCCESS(nt_status) ? SND_OK : SND_ERR_NT(SND_STATUS_HANDLE_CLOSE_FAILED, nt_status);
}

static snd_status_t WINAPI sys_is_wow64(HANDLE process, BOOL *out_is_wow64) {
    SND_CHECK_NULL(process, out_is_wow64);
    *out_is_wow64 = FALSE;

    ULONG_PTR          wow64_info = 0;
    snd_syscall_args_t args       = {.arg1 = process,
                                     .arg2 = (PVOID)(ULONG_PTR)SND_PROCESS_WOW64_INFORMATION,
                                     .arg3 = &wow64_info,
                                     .arg4 = (PVOID)(ULONG_PTR)sizeof(wow64_info),
                                     .arg5 = NULL};
    NTSTATUS           nt_status  = 0;
    SND_TRY(snd_syscall_invoke(SND_HASH_NTQUERYINFORMATIONPROCESS, &args, &nt_status));
    if (SND_NT_FAILURE(nt_status)) {
        return SND_ERR_NT(SND_STATUS_PROCESS_OPEN_FAILED, nt_status);
    }

    *out_is_wow64 = (wow64_info != 0) ? TRUE : FALSE;
    return SND_OK;
}

const snd_process_api_t snd_proc_sys = {.create_process_params = sys_create_process_params,
                                        .free_process_params   = sys_free_process_params,
                                        .create_process        = sys_create_process,
                                        .open_process          = sys_open_process,
                                        .alloc_remote          = sys_alloc_remote,
                                        .free_remote           = sys_free_remote,
                                        .write_remote          = sys_write_remote,
                                        .protect_remote        = sys_protect_remote,
                                        .create_remote_thread  = sys_create_remote_thread,
                                        .terminate_process     = sys_terminate_process,
                                        .close_handle          = sys_close_handle,
                                        .is_wow64              = sys_is_wow64};
