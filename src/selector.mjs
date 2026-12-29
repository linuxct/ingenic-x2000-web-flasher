// SPDX-License-Identifier: AGPL-3.0-or-later
import {digest} from './image.mjs';
import {SELECTOR_SHA256, SELECTOR_SIZE, splProfile} from './disc.mjs';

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
