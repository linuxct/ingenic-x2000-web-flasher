/* SPDX-License-Identifier: GPL-3.0-or-later */
/* A layout match can authorize preserving the SPL, never replacing it.
 * Call only after checking the physical block. SNAPSHOT is scratch once
 * the OTA record has been checked; READBACK must stay byte-for-byte intact. */
#include "sha256.h"

static u8 crc7(const u8 *p, u32 len) {
    u8 value = 0;
    while (len--) {
        value ^= *p++;
        for (unsigned bit = 0; bit < 8; ++bit)
            value = (value << 1) ^ (value & 0x80 ? 0x12 : 0);
    }
    return value >> 1;
}

static int compatible_layout(const struct chip *chip, const u32 *block) {
    static const u8 dec[32] = DISC_DEC_LAYOUT, jul[32] = DISC_JUL_LAYOUT;
    const u8 *p = (const u8 *)block;
    u32 end = p[12] | p[13] << 8;
    u32 family = end == 0x40e4 ? DISC_DEC : end == 0x4114 ? DISC_JUL : 0;
    /* X2000 table 40-4: exact code bounds before any variable-length read. */
    if (!(chip->spl_mask & family) || crc7(p, 15) != p[15] ||
        crc7(p + 0x100, 0x100) != p[14] || crc7(p + 0x800, end - 0x800) != p[9]) return 0;

    /* The discfw hash accepts word-aligned input and a partial word only
     * at the end. Pack the unaligned build signature and complete NAND
     * table through end-of-block into one aligned stream. */
    u8 *data = (u8 *)SNAPSHOT;
    u32 n = 0;
    for (; n < 0x800; ++n) data[n] = p[n];
    data[9] = data[15] = 0;
    for (u32 i = 0x3809; i < 0x3834; ++i) data[n++] = p[i];
    for (u32 i = 0x3e50; i < BLOCK; ++i) data[n++] = p[i];
    struct sha256 ctx;
    u8 digest[32];
    sha256_init(&ctx);
    sha256_update(&ctx, data, n);
    sha256_final(&ctx, digest);
    return same(digest, family == DISC_DEC ? dec : jul, sizeof digest);
}
