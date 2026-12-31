/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SDCR rescue protocol. Each linked binary has one immutable write window.
 * These are logical service indices, never host-specified NAND addresses. */
#define WRITE 0x52534357u
#define INCOMING ((const u32 *)0xa0600000u)
_Static_assert(MAIN_START * BLOCK == 0x200000, "boot staging ends at INCOMING");
#if defined(PROBE_recoveryKernel)
#define FIRST 0u
#define LIMIT 64u
#elif defined(PROBE_recovery)
#define FIRST 64u
#define LIMIT BOOT_INDEX
#elif defined(PROBE_stockSpl) || defined(PROBE_customSpl)
#define FIRST BOOT_INDEX
#define LIMIT (BOOT_INDEX + 1)
#elif defined(PROBE_mainKernel)
#define FIRST MAIN_INDEX
#define LIMIT 344u
#elif defined(PROBE_mainos)
#define FIRST 344u
#define LIMIT MAIN_END
#elif defined(PROBE_ota)
#define FIRST OTA_BLOCK
#define LIMIT (OTA_BLOCK + 1)
#elif defined(PROBE_mac)
#define FIRST MAC_START
#define LIMIT USERDATA_START
#elif defined(PROBE_userdata)
#define FIRST USERDATA_START
#define LIMIT END_INDEX
#endif

struct approval {
    u32 index, inverse, flag;
    u8 before[32], after[32], boot[32], kernel_prefix[32];
    u32 identity_slot;
};
#define APPROVAL ((struct approval *)0xb2401040u)
_Static_assert(sizeof(struct approval) == 144, "rescue approval layout");

static int matches(const u32 *data, const u8 *expected) {
    u8 digest[32];
    boot_digest(data, BLOCK, digest);
    return same(digest, expected, sizeof digest);
}

/* A correction on the target, original or boot anchor requires two
 * independent physical loads matching the approved SHA-256. */
static int read_matching(const struct chip *chip, u32 block, const u8 *digest, int mismatch) {
    int err = read_blocks(chip, block, 1, READBACK);
    if (err) return err;
    if (!block && M->pb) return BOOT_ECC;
    if (!matches(READBACK, digest)) return mismatch;
    if (!M->pb) return OK;
    u32 corrected = M->pe;
    err = read_blocks(chip, block, 1, READBACK);
    if (err) return err;
    M->pe += corrected;
    return matches(READBACK, digest) ? OK : mismatch;
}

static int boot_identity(const struct chip *chip, u32 block) {
    /* Reject incompatible proposals first, then bind the approved source
     * to physical NAND. Neither the host nor the kernel slot selects a revision. */
    enum boot source = boot_kind(chip, APPROVAL->boot);
#ifndef PAIR_WRITER
    if (source == UNRECOGNIZED) return LAYOUT;
#endif
#if defined(PROBE_stockSpl) || defined(PROBE_customSpl)
#ifdef PROBE_stockSpl
    const unsigned custom = 0;
    /* Neither interrupted writes nor incompatible December on E5B2
     * authorize anything except the reviewed July stock repair. */
    enum boot target = source == REPAIR_ONLY || source == TORN ? JULY : source;
#else
    if (source == REPAIR_ONLY || source == TORN) return RESCUE_BOOT;
    const unsigned custom = 1;
    enum boot target = source;
#endif
    /* Match only the current revision or a newer, supported one. */
    for (; target <= JULY; ++target) {
        unsigned i = target - DECEMBER;
        if ((chip->spl_mask & (1u << i)) && same(APPROVAL->after, exact[i][custom], 32)) break;
    }
    if (target > JULY) return RESCUE_BOOT;
#else
    if (source == REPAIR_ONLY) return RESCUE_BOOT;
#endif

    /* No relocation, no corrected reads. For unknown hashes, even a pair
     * writer must see the entire erased tail before preserving the SPL. */
    int full = !block || source == UNRECOGNIZED;
    int err = read_blocks(chip, 0, full ? MAIN_START : 1, READBACK);
    if (err) return err == RECOVERY_ECC ? BOOT_ECC : err;
    if (M->pb) return BOOT_ECC;
    if (!matches(READBACK, APPROVAL->boot)) return RESCUE_BOOT;
    if (full && !erased(READBACK + BLOCK / 4, (MAIN_START - 1) * (BLOCK / 4)))
        return RESCUE_BOOT;
#ifdef PAIR_WRITER
    if (source == UNRECOGNIZED) return compatible_layout(chip, READBACK) ? OK : LAYOUT;
#endif
    if (source != TORN) return OK;

    /* For a known whole-page prefix, the host checks a complete known kernel;
     * recheck the selected slot's first good block before every erase. */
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

static int guard(const struct chip *chip, u32 block) {
    u32 status[2];
    int err = bad_block(chip, block);
    return err ? err : marker(chip, block * PAGES + 1, status);
}

static int replace_block(const struct chip *chip, u32 block, u32 protection) {
    u32 value, status;
    if (nand_set_feature(FEAT_PROTECT, protection & ~A0_PROTECT) ||
        nand_get_feature(FEAT_PROTECT, &value) || value != (protection & ~A0_PROTECT) ||
        nand_get_feature(FEAT_CONFIG, &value) || !(value & CFG_ECC_EN)) return UNLOCK;
    M->erase_attempted = 1;
    if (nand_erase(block, &status) || (status & ST_OIP)) return IO;
    if (status & ST_EFAIL) return ERASE;
    int err = guard(chip, block);
    if (err) return err;
    for (u32 page = 0; page < PAGES; ++page) {
        const u32 *data = INCOMING + page * (NAND_PAGE / 4);
        u32 n = 0;
        while (n < NAND_PAGE / 4 && data[n] == 0xffffffffu) ++n;
        if (n == NAND_PAGE / 4) continue;
        if (nand_program(block * PAGES + page, plane(chip, block), data, &status) ||
            (status & ST_OIP)) return IO;
        if (status & ST_PFAIL) return PROGRAM;
    }
    return OK;
}

static int write_verified(const struct chip *chip, u32 block, u32 protection) {
    if (!matches(INCOMING, APPROVAL->after)) return RECOVERY_DATA;
    int err = replace_block(chip, block, protection);
    u32 check;
    if (nand_set_feature(FEAT_PROTECT, protection) || nand_get_feature(FEAT_PROTECT, &check) ||
        check != protection) return RELOCK;
    if (err) return err;
    return read_matching(chip, block, APPROVAL->after, VERIFY);
}

#ifdef PROBE_ota
/* Require a canonical selector and no other data anywhere in mtd5. */
static int check_ota(const struct chip *chip) {
    if (!exact_record(INCOMING, MAIN) && !exact_record(INCOMING, RECOVERY) &&
        !exact_record(INCOMING, BACKUP)) return RECORD;
    u32 count = MAC_START - OTA_BLOCK - 1;
    for (unsigned sample = 0; sample < 2; ++sample) {
        int err = read_blocks(chip, OTA_BLOCK + 1, count, READBACK);
        if (err) return err;
        if (!erased(READBACK, count * (BLOCK / 4))) return RECORD;
        if (!M->pb) break;
    }
    return OK;
}
#endif

static int writer(const struct chip *chip, u32 index, u32 protection) {
    if (index - FIRST >= LIMIT - FIRST) return BAD_REQUEST;
    if (M->flag != APPROVAL->flag) return CHANGED;
    if (same(APPROVAL->before, APPROVAL->after, 32)) return RECOVERY_DATA;
#if defined(PROBE_stockSpl) || defined(PROBE_customSpl)
    if (!same(APPROVAL->before, APPROVAL->boot, 32)) return RESCUE_BOOT;
    int err = boot_identity(chip, 0);
    return err ? err : write_verified(chip, 0, protection);
#else
    u32 block = index < BOOT_INDEX ? KERNEL_START + index :
                index < MAIN_END ? index - BOOT_INDEX : index;
    int err = boot_identity(chip, block);
    if (err) return err;
#ifdef PROBE_ota
    err = check_ota(chip);
    if (err) return err;
#endif
    err = read_matching(chip, block, APPROVAL->before, RECOVERY_CHANGED);
    if (err) return err;
#ifdef PROBE_ota
    if (!exact_record(READBACK, M->flag)) return CHANGED;
#endif
#if defined(PROBE_ota) || defined(PROBE_mac)
    return write_verified(chip, block, protection);
#else
    /* Only a confirmed failure on the just-written block permits another
     * whole-block attempt. No relocation, host replay, I/O or SPL retries. */
    u32 keys = M->bouncing;
    for (unsigned attempt = 1; ; ++attempt) {
        err = write_verified(chip, block, protection);
        if (attempt == 3 || (err != ERASE && err != PROGRAM && err != VERIFY && err != RECOVERY_ECC))
            return err;
        err = guard(chip, block);
        if (err) return err;
        err = boot_identity(chip, block);
        if (err) return err;
        M->bouncing = keys;
    }
#endif
#endif
}
