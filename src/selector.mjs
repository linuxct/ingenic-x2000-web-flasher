// SPDX-License-Identifier: AGPL-3.0-or-later
import {sha256} from '@noble/hashes/sha2.js';
import {bytesToHex} from '@noble/hashes/utils.js';
import {digest} from './image.mjs';
import {BLOCK, SELECTOR_SHA256, SELECTOR_SIZE, SPL_PROFILES, splProfile, splSupports} from './disc.mjs';
import {SPL_LAYOUT} from './boot-matrix.mjs';

// X2000 SPI NAND header (table 40-4). The header CRC covers both other CRCs.
function crc7(data) {
    let value = 0;
    for (const byte of data) {
        value ^= byte;
        for (let bit = 0; bit < 8; ++bit)
            value = ((value << 1) & 255) ^ (value & 128 ? 0x12 : 0);
    }
    return value >>> 1;
}

// Recognition for preserving an installed bootloader only. The caller must
// independently check the complete erased tail and pin the unmasked bytes.
export function derivativeProfile(first, chip) {
    if (first.length !== BLOCK) return;
    const end = first[12] | first[13] << 8;
    const profile = SPL_PROFILES.find(p => p.end === end);
    if (!profile || !splSupports(profile, chip) || first[15] !== crc7(first.subarray(0, 15)) ||
        first[14] !== crc7(first.subarray(0x100, 0x200)) || first[9] !== crc7(first.subarray(0x800, end))) return;
    // Mask only the code and header CRCs. Pin the complete first page,
    // build signature, raw NAND descriptors and all remaining layout bytes.
    const zero = Uint8Array.of(0);
    const hash = sha256.create().update(first.subarray(0, 9)).update(zero)
        .update(first.subarray(10, 15)).update(zero).update(first.subarray(16, 0x800))
        .update(first.subarray(0x3809, 0x3834)).update(first.subarray(0x3e50));
    if (bytesToHex(hash.digest()) === SPL_LAYOUT[profile.date]) return profile;
}

// Only the fully authenticated factory layout has these offsets. Preserve
// the original for backup and send the writer a finished, verified block.
export function patchSpl(factory, selector) {
    const identity = digest(factory);
    const profile = splProfile(identity);
    if (profile?.stock !== identity) throw new Error('Unrecognized factory SPL');
    if (selector.length !== SELECTOR_SIZE || digest(selector) !== SELECTOR_SHA256)
        throw new Error('Unknown custom SPL selector patch');
    const result = new Uint8Array(factory);
    result.set(selector, 0x2940);
    result[9] = crc7(result.subarray(0x800, profile.end));
    result[15] = crc7(result.subarray(0, 15));
    if (result[14] !== crc7(result.subarray(0x100, 0x200)) || digest(result) !== profile.custom)
        throw new Error('The custom SPL failed verification');
    return {bytes: result, sha256: profile.custom};
}
