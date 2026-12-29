/* SPDX-License-Identifier: GPL-3.0-or-later */
/* SDCR rescue-usb.h: packed physical batches and bad-block maps. */
#define READ   0x52534352u
#define SCAN   0x5253434du
#define REBOOT 0x52534342u

/* Cloner VR_REBOOT is not a ROM request. Use the XBurst2 watchdog with
 * about two seconds for the ROM to return the acknowledgement. */
static int reboot(void) {
    volatile u32 *clkgr = (volatile u32 *)0xb0000020u;
    volatile u32 *tcu = (volatile u32 *)0xb0002000u;
    *clkgr &= ~(1u << 18);           /* enable TCU */
    tcu[0x3c / 4] = 1u << 16;        /* TSCR: start watchdog clock */
    tcu[0x04 / 4] = 0;               /* TCER: stop before reprogramming */
    tcu[0x08 / 4] = 0;               /* TCNT */
    tcu[0x00 / 4] = 1024;            /* TDR */
    tcu[0x0c / 4] = (3u << 3) | 2u;  /* TCSR: RTC / 64 */
    tcu[0x04 / 4] = 1;
    __asm__ volatile("sync" ::: "memory");
    return (tcu[0x04 / 4] & 1) ? OK : REBOOT_FAILED;
}

static int scan(const struct chip *chip, u32 index) {
    u32 start, count;
    switch (index) {
    case 0: start = KERNEL_START; count = BOOT_INDEX; break;
    case MAIN_INDEX: start = MAIN_START; count = MAIN_END - MAIN_INDEX; break;
    case OTA_BLOCK: start = OTA_BLOCK; count = MAC_START - OTA_BLOCK; break;
    case MAC_START: start = MAC_START; count = USERDATA_START - MAC_START; break;
    case USERDATA_START: start = USERDATA_START; count = END_INDEX - USERDATA_START; break;
    default: return BAD_REQUEST;
    }
    /* One bit per physical block, LSB first. Zero the word-alignment pad. */
    u8 *map = (u8 *)READBACK;
    READBACK[(count - 1) / 32] = 0;
    for (u32 i = 0; i < count; i += READ_BATCH) {
        u32 bad = 0;
        for (u32 j = 0; j < READ_BATCH; ++j) {
            int err = bad_block(chip, start + i + j);
            if (err == BAD_BLOCK) bad |= 1u << j;
            else if (err) return err;
        }
        map[i / READ_BATCH] = bad;
    }
    return OK;
}

static enum boot readback_kind(const struct chip *chip) {
    u8 digest[32];
    block_digest(READBACK, digest);
    return boot_kind(chip, digest);
}

static int reader(const struct chip *chip, u32 request) {
    if (M->command == REBOOT) {
        if (request != M->flag || M->flag == ERASED) return CHANGED;
        /* A December SPL can be inspected for repair on E5B2, never booted. */
        if (chip->id == DISC_JULY_ONLY_ID) {
            int err = read_blocks(chip, 0, 1, READBACK);
            if (err) return err;
            if (M->pb) return BOOT_ECC;
            if (readback_kind(chip) != JULY) return RESCUE_BOOT;
        }
        return reboot();
    }
    if (M->command == SCAN) return scan(chip, request);
    /* Bits 16..23 omit slots, except in the two full physical boot batches. */
    u32 index = request & 0xffff, omit = request >> 16;
    if (index % READ_BATCH || index >= END_INDEX || omit >= 255) return BAD_REQUEST;
    u32 block = index < BOOT_INDEX ? KERNEL_START + index :
                index < MAIN_END ? index - BOOT_INDEX : index;
    if (index >= BOOT_INDEX && index < MAIN_INDEX) {
        if (omit) return BAD_REQUEST;
        int err = read_blocks(chip, block, READ_BATCH, READBACK);
        if (err) return err;
        if (M->pb) return BOOT_ECC;
        if (!block && readback_kind(chip) == UNRECOGNIZED) return LAYOUT;
        return OK;
    }
    u32 mask = 0, fixes = 0, n = 0;
    for (u32 i = 0; i < READ_BATCH; ++i) {
        if (omit & (1u << i)) continue;
        u32 *dst = READBACK + n * (BLOCK / 4);
        int err = read_blocks(chip, block + i, 1, dst);
        if (err) return err;
        if (M->pb) {
            mask |= 1u << n;
            fixes += M->pe;
            err = read_blocks(chip, block + i, 1, SNAPSHOT);
            if (err) return err;
            if (!same(dst, SNAPSHOT, BLOCK)) return RECOVERY_CHANGED;
        }
        ++n;
    }
    M->pb = mask;
    M->pe = fixes;
    return OK;
}
