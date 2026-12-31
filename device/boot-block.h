/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Match physical block zero including FiiO's complete partition table. */
#include "boot-layout.h"
#include "interrupted.h"

#if defined(PROBE_mainos) || defined(PROBE_mainKernel) || defined(PROBE_recovery) || defined(PROBE_recoveryKernel)
#define PAIR_WRITER
#endif

enum boot { UNRECOGNIZED, TORN, REPAIR_ONLY, DECEMBER, MARCH, JULY, DERIVATIVE };
_Static_assert(DISC_DEC == 1 && DISC_MAR == 2 && DISC_JUL == 4 &&
               sizeof exact / sizeof *exact == JULY - DECEMBER + 1, "chronological SPL pairs");

static enum boot boot_kind(const struct chip *chip, const u8 *digest) {
    for (unsigned i = 0; i < sizeof exact / sizeof *exact; ++i) {
        if (!same(digest, exact[i][0], 32) && !same(digest, exact[i][1], 32)) continue;
        if (chip->spl_mask & (1u << i)) return DECEMBER + i;
        return !i && (chip->spl_mask & DISC_JUL) ? REPAIR_ONLY : UNRECOGNIZED;
    }
    if (!(chip->spl_mask & DISC_JUL)) return UNRECOGNIZED;
    for (unsigned i = 0; i < sizeof interrupted / sizeof *interrupted; ++i)
        if (same(digest, interrupted[i], 32)) return TORN;
    return UNRECOGNIZED;
}
