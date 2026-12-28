/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SDCR boot-block.h: hashes of physical block zero including FiiO's table. */
static const u8 stock_block[32] =
    "\xfe\x42\x53\x19\xde\x19\x2c\xe1\xbb\xef\xe1\x06\x5e\x41\x9a\xd7"
    "\xfb\x05\x43\x43\xd4\x8e\x98\xdb\x7b\xdf\xac\x9d\x98\xd9\x31\x23";
static const u8 custom_block[32] =
    "\x93\x2d\x67\x12\x98\x7c\x73\x6e\xaf\x49\xde\xc0\x96\x78\x5c\xf8"
    "\xbb\xde\x13\x8b\xbf\x99\x66\x8c\xb4\xec\x6a\xa4\x49\xd9\x12\x37";
#include "interrupted.h"

static int boot_identity(const struct chip *chip, u32 block) {
    /* The SPL writer additionally reads the entire 2 MiB boot partition.
     * Never relocate, skip a bad block or accept even corrected boot data. */
    int err = read_blocks(chip, 0, block ? 1 : MAIN_START, READBACK);
    if (err) return err == RECOVERY_ECC ? BOOT_ECC : err;
    if (M->pb) return BOOT_ECC;
    if (!matches(READBACK, APPROVAL->boot)) return RESCUE_BOOT;
    if (!block && !erased(READBACK + BLOCK / 4, (MAIN_START - 1) * (BLOCK / 4)))
        return RESCUE_BOOT;
    if (same(APPROVAL->boot, stock_block, 32) || same(APPROVAL->boot, custom_block, 32))
        return OK;

    /* Only a known sequence of whole pages followed by erased bytes,
     * never another table. The host checks a complete known kernel; here
     * recheck the selected slot's first good block before every erase. */
    unsigned i = 0;
    while (i < sizeof interrupted / sizeof *interrupted && !same(APPROVAL->boot, interrupted[i], 32))
        ++i;
    if (i == sizeof interrupted / sizeof *interrupted) return LAYOUT;
    u32 slot = APPROVAL->identity_slot;
    if (slot != MAIN && slot != RECOVERY) return RESCUE_MAIN;
    u32 anchor = slot == MAIN ? MAIN_START : KERNEL_START;
    u32 end = anchor + 64;
    while (anchor < end) {
        err = bad_block(chip, anchor);
        if (!err) break;
        if (err != BAD_BLOCK) return err;
        ++anchor;
    }
    if (anchor == end || block == anchor) return RESCUE_MAIN;
    err = read_matching(chip, anchor, APPROVAL->kernel_prefix, RESCUE_MAIN);
    if (err) return err;
    return READBACK[0] == 0x56190527u ? OK : RESCUE_MAIN;
}
