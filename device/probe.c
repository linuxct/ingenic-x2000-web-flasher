/* SPDX-License-Identifier: GPL-3.0-or-later */
/* DISC RAM probes, derived from SDCR spl/{probe.c,recovery-usb.h,rescue-usb.h}.
 * The ROM runs one request at a time after the diskOS LPDDR3 bootstrap. */
#include "nand.h"
#include "boot-matrix.h"

#if defined(PROBE_reader) + defined(PROBE_mainos) + defined(PROBE_mainKernel) + \
    defined(PROBE_recovery) + defined(PROBE_recoveryKernel) + defined(PROBE_stockSpl) + \
    defined(PROBE_customSpl) + defined(PROBE_ota) + defined(PROBE_mac) + defined(PROBE_userdata) != 1
#error "Select exactly one probe"
#endif

struct chip {
    u16 id, ecc_bad;
    u8 ecc_bits, cache_addr, two_plane, spl_mask;
};
static const struct chip CHIPS[] = {
#define NAND(id, oob, strength, bits, bad, addr, planes) {id, bad, bits, addr, planes, DISC_SPL_MASK(id)},
#include "nand_profiles.h"
#undef NAND
};
_Static_assert(sizeof CHIPS / sizeof *CHIPS == 21, "factory DISC NAND allowlist");

#define PAGES 64u
#define BLOCK (NAND_PAGE * PAGES)
#define READ_BATCH 8u
#define MAIN_START (0x00200000u / BLOCK)
#define KERNEL_START (0x08a00000u / BLOCK)
#define OTA_BLOCK (0x0ab00000u / BLOCK)
#define BOOT_INDEX (OTA_BLOCK - KERNEL_START)
#define MAIN_INDEX (BOOT_INDEX + MAIN_START)
#define MAIN_END (MAIN_INDEX + KERNEL_START - MAIN_START)
#define MAC_START (0x0ac00000u / BLOCK)
#define USERDATA_START (0x0ad00000u / BLOCK)
#define END_INDEX (0x10000000u / BLOCK)
_Static_assert(BLOCK == 131072 && MAIN_START == 16 && BOOT_INDEX == 264 &&
               MAIN_INDEX == 280 && MAIN_END == OTA_BLOCK && OTA_BLOCK == 1368 &&
               MAC_START == 1376 && USERDATA_START == 1384 && END_INDEX == 2048,
               "DISC rescue indices");
#define READBACK ((u32 *)0xa0400000u)
#define SNAPSHOT ((u32 *)0xa0a00000u)
#define REQUEST 0x31514552u
#define DONE    0x314e4f44u

enum flag { UNKNOWN, MAIN, RECOVERY, BACKUP, ERASED };
static const char names[][12] = {"", "ota:kernel", "ota:kernel2", "ota:backup", "erased"};
/* Wire values, including holes for omitted SDCR boot/diagnostic commands. */
enum error { OK, BAD_REQUEST, IO, CHIP, CONFIG, BAD_BLOCK = 6, LAYOUT, RECORD, CHANGED,
             UNLOCK = 11, ERASE, PROGRAM, VERIFY, RELOCK, MARKER, BOOT_ECC = 24,
             UNPROTECTED, RECOVERY_ECC = 28, RECOVERY_CHANGED, RECOVERY_DATA,
             RESCUE_BOOT, RESCUE_MAIN, REBOOT_FAILED, MASK_ROM_FAILED, POWER_OFF_FAILED };
struct mailbox {
    u32 magic, nonce, command, expected, expected_id;
    u32 pb, pe, held, bouncing, id, flag, erase_attempted, error;
    char selected[12];
};
_Static_assert(sizeof(struct mailbox) == 64, "USB protocol");
#define M ((volatile struct mailbox *)0xb2401000u)

#define PB(off) (*(volatile u32 *)(0xb0010100u + (off)))
#define KEYS (7u << 13)   /* VOL+, VOL-, PLAY; active low */
#define PLAY (1u << 15)
static void sample(void) {
    /* Set input direction before selecting GPIO. Leave PE31 (power) alone. */
    PB(0x34) = KEYS; /* PAT1S */
    PB(0x24) = KEYS; /* MSKS */
    PB(0x18) = KEYS; /* INTC */
    PB(0x98) = KEYS; /* clear pull-down */
    PB(0x84) = KEYS; /* enable pull-up */
    u32 low = KEYS, high = KEYS;
    for (unsigned i = 0; i < 8; ++i) {
        for (unsigned j = 0; j < 2048; ++j) __asm__ volatile("nop");
        u32 pins = PB(0);
        low &= ~pins;
        high &= pins;
    }
    M->held = low;
    M->bouncing = KEYS & ~(low | high);
}

static int same(const void *a, const void *b, unsigned len) {
    const u8 *p = a, *q = b;
    while (len--) if (*p++ != *q++) return 0;
    return 1;
}

static const struct chip *identify(void) {
    for (int addr = 1; addr >= 0; --addr) {
        u32 id;
        if (nand_reset() || nand_read_id(addr, &id)) return 0;
        M->id = id;
        /* Stop on the first audited ID, even if the installed SPL cannot boot it. */
        for (unsigned i = 0; i < sizeof CHIPS / sizeof *CHIPS; ++i)
            if (CHIPS[i].id == id) return &CHIPS[i];
    }
    return 0;
}

static u32 plane(const struct chip *chip, u32 block) {
    return chip->two_plane && (block & 1) ? 4096 : 0;
}

/* FiiO and discfw use spare byte zero of page zero with ECC enabled. Even
 * uncorrectable data can have a valid factory marker. Never infer a gap
 * from C0. Return both codes for callers that also need the page data. */
static int marker(const struct chip *chip, u32 page, u32 status[2]) {
    u32 col = plane(chip, page / PAGES) | NAND_PAGE;
    u32 spare[2];
    for (unsigned i = 0; i < 2; ++i) {
        if (nand_page_read(page, &status[i]) || (status[i] & ST_OIP) ||
            nand_read_cache(col, &spare[i], 4)) return IO;
    }
    if ((spare[0] ^ spare[1]) & 255) return MARKER;
    return (spare[0] & 255) == 255 ? OK : BAD_BLOCK;
}

static int bad_block(const struct chip *chip, u32 block) {
    u32 status[2];
    return marker(chip, block * PAGES, status);
}

static int read_blocks(const struct chip *chip, u32 block, u32 count, u32 *dst) {
    M->pb = M->pe = 0;
    for (u32 p = 0; p < count * PAGES; ++p) {
        u32 page = block * PAGES + p, col = plane(chip, page / PAGES);
        u32 status[2], loads = 1;
        /* Page one is an additional guard, not a second BBT rule. */
        if (p % PAGES < 2) {
            int err = marker(chip, page, status);
            if (err) return err;
            loads = 2;
        } else if (nand_page_read(page, status) || (status[0] & ST_OIP)) return IO;
        u32 corrected = 0;
        for (u32 i = 0; i < loads; ++i) {
            u32 ecc = (status[i] >> 4) & ((1u << chip->ecc_bits) - 1);
            if ((chip->ecc_bad >> ecc) & 1u) {
                M->bouncing = page * 256 + (status[i] & 255);
                return RECOVERY_ECC;
            }
            corrected |= ecc;
        }
        if (corrected) {
            M->pb |= 1u << (p / PAGES);
            ++M->pe;
        }
        if (nand_read_cache(col, dst + p * (NAND_PAGE / 4), NAND_PAGE)) return IO;
    }
    return OK;
}

static int erased(const u32 *data, u32 words) {
    while (words--) if (*data++ != 0xffffffffu) return 0;
    return 1;
}

static int exact_record(const u32 *data, u32 flag) {
    if (flag == ERASED) return erased(data, BLOCK / 4);
    const u8 *p = (const u8 *)data;
    unsigned n = flag == RECOVERY ? 11 : 10;
    if (!same(p, names[flag], n)) return 0;
    for (unsigned i = n; i < 256; ++i) if (p[i] != ' ') return 0;
    return erased(data + 256 / 4, (BLOCK - 256) / 4);
}

#include "boot-block.h"

#ifdef PROBE_reader
#include "reader.h"
#else
#include "writer.h"
#endif

static int inspect(void) {
    nand_init();
    const struct chip *chip = identify();
    if (!chip) return CHIP;
    if (M->expected_id != chip->id) {
#ifdef PROBE_reader
        /* Only the first full boot batch can discover the NAND ID. */
        if (M->expected_id || M->command != READ || M->expected != BOOT_INDEX)
#endif
            return BAD_REQUEST;
    }
    nand_set_cache_addr_bytes(chip->cache_addr);
    u32 config, protection;
    if (nand_get_feature(FEAT_CONFIG, &config) || !(config & CFG_ECC_EN) ||
        nand_get_feature(FEAT_PROTECT, &protection)) return CONFIG;
#ifdef PROBE_reader
    int guard = usb_protection(chip->id, config, protection);
    if (guard) return guard;
#else
    if (!(protection & A0_PROTECT)) return UNPROTECTED;
#endif
    int err = read_blocks(chip, OTA_BLOCK, 1, SNAPSHOT);
    if (err) return err;
    if (exact_record(SNAPSHOT, MAIN)) M->flag = MAIN;
    else if (exact_record(SNAPSHOT, BACKUP)) M->flag = BACKUP;
    else if (exact_record(SNAPSHOT, RECOVERY)) M->flag = RECOVERY;
#if defined(PROBE_reader) || defined(PROBE_ota)
    else if (exact_record(SNAPSHOT, ERASED)) M->flag = ERASED;
#endif
    else return RECORD;
    if (M->pb) {
        err = read_blocks(chip, OTA_BLOCK, 1, SNAPSHOT);
        if (err) return err;
        if (!exact_record(SNAPSHOT, M->flag)) return CHANGED;
        M->pb = M->pe = 0;
    }
#ifdef PROBE_reader
    return reader(chip, M->expected);
#else
    return writer(chip, M->expected, protection);
#endif
}

void probe(void) {
#ifdef PROBE_reader
    usb_commit_shutdown();
#endif
    if (M->magic != REQUEST) return;
    M->magic = 0; /* Consume before acting; a second START1 is not a request. */
    M->flag = UNKNOWN;
    M->id = M->erase_attempted = 0;
    M->error = BAD_REQUEST;
    sample();
#ifdef PROBE_reader
    if (M->command == READ || M->command == SCAN || M->command == REBOOT ||
        M->command == MASK_ROM_RESCUE || M->command == POWER_OFF_RESCUE)
#else
    /* A fresh mailbox alone cannot re-arm a consumed SRAM approval, even
     * on NAND failure. Keep the nonce and request fields for the ROM echo. */
    u32 inverse = APPROVAL->inverse;
    APPROVAL->inverse = 0;
    __asm__ volatile("sync" ::: "memory");
    if (M->command == WRITE && M->expected == APPROVAL->index && ~M->expected == inverse)
#endif
        M->error = inspect();
    u32 selected = M->flag;
    if (!M->error && (M->held & PLAY)) selected = RECOVERY;
    for (unsigned i = 0; i < sizeof M->selected; ++i) M->selected[i] = names[selected][i];
    __asm__ volatile("sync" ::: "memory");
    M->magic = DONE;
}
