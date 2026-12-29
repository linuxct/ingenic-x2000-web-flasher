/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Match physical block zero including FiiO's complete partition table. */
#include "sha256.h"
#include "interrupted.h"

static void block_digest(const u32 *data, u8 digest[32]) {
    struct sha256 ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, data, BLOCK);
    sha256_final(&ctx, digest);
}

enum boot { UNRECOGNIZED, TORN, REPAIR_ONLY, DECEMBER, JULY };

static enum boot boot_kind(const struct chip *chip, const u8 *digest) {
    if (same(digest, jul_stock, 32) || same(digest, jul_custom, 32)) return JULY;
    if (same(digest, dec_stock, 32) || same(digest, dec_custom, 32))
        return chip->id == DISC_JULY_ONLY_ID ? REPAIR_ONLY : DECEMBER;
    for (unsigned i = 0; i < sizeof interrupted / sizeof *interrupted; ++i)
        if (same(digest, interrupted[i], 32)) return TORN;
    return UNRECOGNIZED;
}
