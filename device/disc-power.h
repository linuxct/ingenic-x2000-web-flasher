/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Shared by the DISC WebUSB and offline rescue readers. Compile the pinned
 * SFC driver here so the reader has a lock-only path, not a general NAND
 * feature setter. The link still rejects erase, program and set_feature. */
#include "disc-sfc.c"

#define MASK_ROM_RESCUE  0x52534355u
#define POWER_OFF_RESCUE 0x52534350u
#define CPM_SLPC (CPM_BASE + 0xccu)
#define CPM_CPSPR (CPM_BASE + 0x34u)
#define SW_BOOT 0x42575300u
#define SW_USB (SW_BOOT | 2u)

/* A0h full-array protection, not an unlock mask. Some devices have BP3/TB
 * where others have reserved bits or INV/CMP. Never set BRWD or SP. */
static u32 full_lock(u32 id) {
    /* Keep the positive allowlist in halfwords instead of a branch tree. */
    static const u16 bp[] = {
        0x0b12, 0xa1e5, 0xba72, 0xc952, /* XTX C, FM, ZD, HYF */
        0xc222, 0xc226, 0xc2a6,         /* MX35L/UF2GE4 */
        0xc832, 0xc852, 0xc892,         /* GD5F2GQ5/M7 */
        0xc8b2, 0xc8d2,                 /* GD5F2GQ4UC/UB */
        0xe522, 0xe572, 0xe5b2, 0xe5f2, /* DS35X2GA/GBS/GB */
    };
    for (unsigned i = 0; i < sizeof bp / sizeof *bp; ++i)
        if (id == bp[i]) return 0x38; /* BP2..0 */
    if (id == 0x2c24 || id == 0xcd72) return 0x7c; /* XT26G02E, F35SQA002G: BP3..0 and TB */
    return 0; /* require a cold start */
}

/* GD5F2GM7UE §11.2: FiiO Linux sets BPL with the array unlocked. FFh
 * preserves BPL. Only this part's idle, unprotected warm handoff needs
 * a power-on reset. Reject anything but the verified power-on state. */
static int reset_command(u32 opcode) {
    cdt(T_RESET, CDT_LINK(0, 0, 0), CDT_XFER(0, 0, 0, opcode), 0, 0);
    send(T_RESET, 0, 0, 0, 0, 0);
    return end();
}

static int reset_m7(void) {
    if (reset_command(0x66) || reset_command(0x99)) return RELOCK;
    /* tVSL = 2 ms. Even one cycle per iteration at 1.2 GHz exceeds it. */
    for (u32 i = 0; i < 4000000; ++i) __asm__ volatile("nop");
    u32 check;
    if (nand_get_feature(FEAT_STATUS, &check) || check ||
        nand_read_id(1, &check) || check != 0xc892 ||
        nand_get_feature(FEAT_CONFIG, &check) || check != CFG_ECC_EN ||
        nand_get_feature(FEAT_PROTECT, &check) || check != 0x38) return RELOCK;
    return OK;
}

/* FiiO Linux clears BP during probe; RESET (ff) does not restore it.
 * Only the initial boot read may consume the X2000's software USB handoff.
 * No host-provided feature address/value, WREN, OTP or configuration write. */
static int usb_protection(u32 id, u32 config, u32 protection) {
    if (!M->expected_id && M->expected == BOOT_INDEX && r32(CPM_SLPC) == SW_BOOT) {
        w32(CPM_SLPC, 0);
        __asm__ volatile("sync" ::: "memory");
        if (r32(CPM_SLPC)) return UNPROTECTED;
        if (!protection && r32(CPM_CPSPR) == 0x3535 && !(config & 0xc0)) {
            const u32 locked = full_lock(id);
            u32 check;
            if (!locked || nand_get_feature(FEAT_STATUS, &check) || check ||
                nand_get_feature(FEAT_PROTECT, &check) || check) return UNPROTECTED;
            if (id == 0xc892 && config == 0x19) return reset_m7();
            send(T_SETF, 1, 0, 0, FEAT_PROTECT, 1);
            if (wr(&locked, 1) || nand_get_feature(FEAT_PROTECT, &protection) ||
                protection != locked || nand_get_feature(FEAT_CONFIG, &check) ||
                check != config) return RELOCK;
        }
    }
    return (protection & A0_PROTECT) ? OK : UNPROTECTED;
}

/* Cloner VR_REBOOT is a U-Boot command, not a ROM request. Give the ROM
 * two seconds to return the ACK. XBurst2 softburn consumes SLPC bits 1:0. */
static int usb_restart(int mask_rom) {
    u32 saved = r32(CPM_SLPC);
    if (mask_rom) {
        w32(CPM_SLPC, SW_USB);
        __asm__ volatile("sync" ::: "memory");
        if (r32(CPM_SLPC) != SW_USB) {
            w32(CPM_SLPC, saved);
            return MASK_ROM_FAILED;
        }
    }
    volatile u32 *tcu = (volatile u32 *)0xb0002000u;
    w32(CPM_BASE + CPM_CLKGR, r32(CPM_BASE + CPM_CLKGR) & ~(1u << 18));
    tcu[0x3c / 4] = 1u << 16;        /* TSCR: start watchdog clock */
    tcu[0x04 / 4] = 0;
    tcu[0x08 / 4] = 0;
    tcu[0x00 / 4] = 1024;
    tcu[0x0c / 4] = (3u << 3) | 2u;  /* RTC / 64 */
    tcu[0x04 / 4] = 1;
    __asm__ volatile("sync" ::: "memory");
    if (tcu[0x04 / 4] & 1) return OK;
    if (mask_rom) w32(CPM_SLPC, saved);
    return REBOOT_FAILED;
}

#define RTC_BASE 0xb0003000u
#define RTCCR (RTC_BASE + 0x00u)
#define WENR  (RTC_BASE + 0x3cu)
#define WRDY  (1u << 7)

static int rtc_wait(u32 reg, u32 bit) {
    for (unsigned i = 0; i < 65536; ++i)
        if (r32(reg) & bit) return 1;
    return 0;
}

static int rtc_write(u32 offset, u32 value) {
    if (!rtc_wait(RTCCR, WRDY)) return 0;
    w32(WENR, 0xa55au);
    if (!rtc_wait(RTCCR, WRDY) || !rtc_wait(WENR, 1u << 31) || !rtc_wait(RTCCR, WRDY)) return 0;
    w32(RTC_BASE + offset, value);
    return rtc_wait(RTCCR, WRDY);
}

/* Shutdown can cut USB before the host reads an ACK. Bind the second
 * START1 to the acknowledged request and invalidate it on any invocation.
 * Nonzero initializer: the SRAM loader has no BSS initialization. */
#define POWER_LATCHED 0x31525750u /* PWR1: RTC drives PWRON low */
static volatile struct { u32 armed, nonce, id, flag; } shutdown = {.flag = ~0u};

static int usb_finish(u32 command) {
    if (command != POWER_OFF_RESCUE) return usb_restart(command == MASK_ROM_RESCUE);
    w32(CPM_BASE + CPM_CLKGR, r32(CPM_BASE + CPM_CLKGR) & ~(1u << 27));
    if (!rtc_wait(RTCCR, WRDY)) return POWER_OFF_FAILED;
    shutdown.nonce = M->nonce;
    shutdown.id = M->id;
    shutdown.flag = M->flag;
    shutdown.armed = 1;
    return OK;
}

static void usb_commit_shutdown(void) {
    u32 armed = shutdown.armed;
    shutdown.armed = 0;
    if (!armed || M->magic != DONE || M->command != POWER_OFF_RESCUE) return;
    int valid = M->nonce == shutdown.nonce && M->id == shutdown.id && M->id == M->expected_id &&
                M->flag == shutdown.flag && M->flag == M->expected && !M->error && !M->erase_attempted;
    M->error = valid ? POWER_OFF_FAILED : BAD_REQUEST;
    __asm__ volatile("sync" ::: "memory");
    /* DISC 2.73 jz_hibernate: 1 s wake debounce, 125 ms reset hold,
     * clear wake status, disable alarm wake and request RTC power down. */
    if (!valid || !rtc_wait(RTCCR, WRDY)) return;
    /* HCR.PD freezes the RTC controls (X2000 §25.5.5). USB can keep the
     * DISC running with PWRON already low. Do not write a frozen RTC. */
    if (!(r32(RTC_BASE + 0x20) & 1)) {
        if (!rtc_write(0x24, 0x7fe0) || !rtc_write(0x28, 0x800) ||
            !rtc_write(0x30, 0) || !rtc_write(0x2c, 0) || !rtc_write(0, r32(RTCCR) | 1) ||
            !rtc_write(0x20, 1) || !(r32(RTC_BASE + 0x20) & 1)) return;
    }
    M->error = OK;
    __asm__ volatile("sync" ::: "memory");
    M->magic = POWER_LATCHED;
}
