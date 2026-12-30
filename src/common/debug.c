#if SND_DEBUG
#include <ctype.h>
#include <stdio.h>
#endif
#include <sindri/common/debug.h>
#include <stdint.h>

void snd_dump_hex(const void *dat, size_t len_dat, uintptr_t base_addr) {
#if SND_DEBUG
    if (!dat || len_dat == 0) {
        return;
    }

    uintptr_t   real_offset = (uintptr_t)dat - base_addr;
    const BYTE *bytes       = (const BYTE *)dat;
    char        line[128];

    for (size_t i = 0; i < len_dat; i += 0x10) {
        int pos = snprintf(line, sizeof(line), "0x%08zX\t", (size_t)(real_offset + i));
        if (pos < 0 || (size_t)pos >= sizeof(line)) {
            continue;
        }

        for (size_t j = 0; j < 16 && (size_t)pos < sizeof(line); j++) {
            int n = (i + j < len_dat) ? snprintf(line + pos, sizeof(line) - (size_t)pos, "%02x ", bytes[i + j])
                                      : snprintf(line + pos, sizeof(line) - (size_t)pos, "   ");
            if (n < 0) {
                break;
            }
            pos += n;
        }

        if ((size_t)pos + 3 < sizeof(line)) {
            line[pos++] = ' ';
            line[pos++] = ' ';
        }

        for (size_t j = 0; j < 16 && (size_t)pos + 1 < sizeof(line); j++) {
            if (i + j < len_dat) {
                BYTE c      = bytes[i + j];
                line[pos++] = isprint(c) ? (char)c : '.';
            } else {
                line[pos++] = ' ';
            }
        }
        line[pos] = '\0';

        SND_DEBUG_PRINT("%s\n", line);
    }
#else
    (void)dat;
    (void)len_dat;
    (void)base_addr;
#endif
}
