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

#if defined(PROBE_mainos) || defined(PROBE_mainKernel) || defined(PROBE_recovery) || defined(PROBE_recoveryKernel)
#define PAIR_WRITER
#endif
#if defined(PROBE_reader) || defined(PAIR_WRITER)
#include "boot-layout.h"
#endif

enum boot { UNRECOGNIZED, TORN, REPAIR_ONLY, DECEMBER, JULY, DERIVATIVE };

static enum boot boot_kind(const struct chip *chip, const u8 *digest) {
    if (same(digest, jul_stock, 32) || same(digest, jul_custom, 32))
        return chip->spl_mask & DISC_JUL ? JULY : UNRECOGNIZED;
    if (same(digest, dec_stock, 32) || same(digest, dec_custom, 32)) {
        if (chip->spl_mask & DISC_DEC) return DECEMBER;
        return chip->spl_mask & DISC_JUL ? REPAIR_ONLY : UNRECOGNIZED;
    }
    if (!(chip->spl_mask & DISC_JUL)) return UNRECOGNIZED;
    for (unsigned i = 0; i < sizeof interrupted / sizeof *interrupted; ++i)
        if (same(digest, interrupted[i], 32)) return TORN;
    return UNRECOGNIZED;
}
