// SPDX-License-Identifier: AGPL-3.0-or-later
import {NAND_MATRIX} from './boot-matrix.mjs';

// Probe indices, not raw NAND addresses. The first 16 physical blocks are
// read-only except for block zero in the dedicated, digest-gated SPL writers.
export const BLOCK = 128 << 10, BOOT = 264, MAIN = 280, BATCH = 8;
export const SLOTS = {
    recoveryKernel: {label: 'Recovery kernel', group: 0, start: 0, end: 64, limit: 8 << 20},
    recovery: {label: 'Recovery filesystem', group: 0, start: 64, end: BOOT, limit: 24 << 20},
    mainKernel: {label: 'MainOS kernel', group: MAIN, start: MAIN, end: 344, limit: 8 << 20},
    mainos: {label: 'MainOS filesystem', group: MAIN, start: 344, end: 1368, limit: 120 << 20},
    ota: {label: 'Boot selector', group: 1368, start: 1368, end: 1376, limit: 1 << 20, fixed: true},
    mac: {label: 'MAC/calibration', group: 1376, start: 1376, end: 1384, limit: 1 << 20, fixed: true},
    userdata: {label: 'Userdata', group: 1384, start: 1384, end: 2048, limit: 83 << 20},
};
export const FACTORY_KEYS = ['recoveryKernel', 'recovery', 'mainKernel', 'mainos', 'spl'];
export const GROUP_END = new Map(Object.values(SLOTS).map(slot => [slot.group, slot.end]));
// SHA-256 of the entire 2 MiB boot partition, including the table and erased tail.
// The same selector fits all builds. March and July share a CRC extent, not an identity.
export const DEC = Object.freeze({
    date: '20251219', end: 0x40e4, bit: 1,
    stock: '55653576e5fc4dbd680203f4250ecd77d249d37ed775377453ea2f164f263a27',
    custom: '89b8c943b1ea27a4e85262a3ae72ee77fb1d941253b64ba3a770b7619c01c2e0',
});
export const MAR = Object.freeze({
    date: '20260327', end: 0x4114, bit: 2,
    stock: 'a877bdb11f738cbcfca3a1d5721b06713cb9ca44193fbfc78bd5358a2fd10e8c',
    custom: '589b30c4401b4455844417124e9d3bda195c2798085648edd396dfc7079439e0',
});
export const JUL = Object.freeze({
    date: '20260724', end: 0x4114, bit: 4,
    stock: '3a3c248bacb69556cb8cb38e4a85414e81ef34fc9fdb506d23f3207dcd1719bc',
    custom: 'eaff1050385e78cc4f8a99294d0c8507b2def7dc49167d370a3135b095c0875a',
});
export const SPL_PROFILES = Object.freeze([DEC, MAR, JUL]);
export const SELECTOR_SIZE = 0xcc;
export const SELECTOR_SHA256 = '5ee1a9f0861a69571a3e353f343f7a30f78197d06465b436db5e95c0c836beae';
export function splProfile(sha256, profiles = SPL_PROFILES) {
    return profiles.find(p => sha256 === p.stock || sha256 === p.custom);
}
export const DDR = '907f4c924d5d5a733e532cd07efec58f24baa566f104ab058f59686808579fb9';
// A reviewed USB reader may recognize a chip even if no SPL boots it.
export const NAND_IDS = Object.freeze(Object.keys(NAND_MATRIX).map(Number));
export function splSupports(profile, chip) {
    return Boolean(NAND_MATRIX[chip] & profile.bit);
}
