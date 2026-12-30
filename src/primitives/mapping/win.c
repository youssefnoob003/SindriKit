#include <sindri/primitives/mapping.h>
#include <sindri/primitives/os_api.h>
#include <sindri/primitives/status.h>
#include <windows.h>

/*
 * NOTE: This function relies on OpenFileMappingW and is subject to the Win32 sandbox.
 * It only accepts standard DOS paths (e.g., "C:\file.ext") or Win32 namespaces
 * (e.g., "Local\MappingName").
 *
 * Do NOT use this function for absolute NT Object Manager paths (e.g., "\KnownDlls\...").
 * The Win32 subsystem will prepend its namespace, corrupting the path, and it will
 * fail with OS Error 161 (ERROR_BAD_PATHNAME). Use the Nt or sys API instead.
 */
static snd_status_t WINAPI win_mapping_open(const wchar_t *section_name, HANDLE *out_handle) {
    SND_CHECK_NULL(out_handle, section_name);

    HANDLE handle = OpenFileMappingW(FILE_MAP_READ, FALSE, section_name);
    if (!handle) {
        return SND_ERR_W32(SND_STATUS_MAPPING_OPEN_FAILED);
    }

    *out_handle = handle;
    return SND_OK;
}

static snd_status_t WINAPI win_mapping_view(HANDLE section_handle, PVOID *out_base, SIZE_T *out_size) {
    SND_CHECK_NULL(section_handle, out_base, out_size);

    PVOID base = MapViewOfFile(section_handle, FILE_MAP_READ, 0, 0, 0);
    if (!base) {
        return SND_ERR_W32(SND_STATUS_MAPPING_VIEW_FAILED);
    }

    MEMORY_BASIC_INFORMATION mbi = {0};
    if (VirtualQuery(base, &mbi, sizeof(mbi)) == 0) {
        UnmapViewOfFile(base);
        return SND_ERR_W32(SND_STATUS_MAPPING_QUERY_FAILED);
    }

    *out_base = base;
    *out_size = mbi.RegionSize;
    return SND_OK;
}

static snd_status_t WINAPI win_mapping_unmap(PVOID base_address) {
    SND_CHECK_NULL(base_address);

    return UnmapViewOfFile(base_address) ? SND_OK : SND_ERR_W32(SND_STATUS_FREE_FAILED);
}

static snd_status_t WINAPI win_mapping_close(HANDLE handle) {
    if (!handle || handle == INVALID_HANDLE_VALUE) {
        return SND_OK;
    }

    if (!CloseHandle(handle)) {
        return SND_ERR_W32(SND_STATUS_MAPPING_HANDLE_CLOSE_FAILED);
    }

    return SND_OK;
}

const snd_mapping_api_t snd_map_win = {
    .open = win_mapping_open, .view = win_mapping_view, .unmap = win_mapping_unmap, .close = win_mapping_close};
