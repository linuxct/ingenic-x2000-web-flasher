// SPDX-License-Identifier: AGPL-3.0-or-later
import {sha256} from '@noble/hashes/sha2.js';
import {bytesToHex} from '@noble/hashes/utils.js';
import {BLOCK, SLOTS, splProfile} from './disc.mjs';
import {validateRootfs} from './squashfs.mjs';

export const digest = bytes => bytesToHex(sha256(bytes));
export function equal(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
    return true;
}

const crcTable = Uint32Array.from({length: 256}, (_, n) => {
    for (let i = 0; i < 8; ++i) n = (n >>> 1) ^ ((n & 1) ? 0xedb88320 : 0);
    return n;
});
export function crc32(bytes) {
    let value = -1;
    for (let i = 0; i < bytes.length; i++) value = crcTable[(value ^ bytes[i]) & 255] ^ (value >>> 8);
    return ~value >>> 0;
}

// Only the DISC's uncompressed Linux/MIPS legacy uImage. Bound the declared
// length before using it to plan a read of a retained kernel from NAND.
export function kernelSize(bytes) {
    if (bytes.length < 64) throw new Error('Short uImage header');
    const header = new Uint8Array(bytes.subarray(0, 64));
    const view = new DataView(header.buffer);
    const size = 64 + view.getUint32(12), check = view.getUint32(4);
    view.setUint32(4, 0);
    if (view.getUint32(0) !== 0x27051956 || size < BLOCK || size > 8 << 20 ||
        view.getUint32(16) !== 0x80f00000 || view.getUint32(20) !== 0x80f00000 ||
        view.getUint32(28) !== 0x05050200 || crc32(header) !== check)
        throw new Error('Invalid DISC uImage header or CRC');
    return size;
}

export function validateImage(target, bytes) {
    if (!(bytes instanceof Uint8Array)) throw new TypeError('Expected image bytes');
    if (target === 'spl') {
        const identity = bytes.length === 2 << 20 && digest(bytes);
        if (!splProfile(identity)) throw new Error('Unsupported DISC SPL');
        return identity;
    }
    if (!Object.hasOwn(SLOTS, target) || !bytes.length || bytes.length > SLOTS[target].limit)
        throw new Error(`Unknown target or invalid ${target} size`);
    if (target === 'mainos' || target === 'recovery') return validateRootfs(bytes, target);
    if (target === 'ota') {
        const name = new TextDecoder().decode(bytes.subarray(0, 256)).replace(/ +$/, '');
        const flag = ['', 'ota:kernel', 'ota:kernel2', 'ota:backup'].indexOf(name);
        if (flag < 1 || bytes.length !== SLOTS.ota.limit ||
            !equal(bytes.subarray(0, 256), new TextEncoder().encode(name.padEnd(256))) ||
            !bytes.subarray(256).every(b => b === 255)) throw new Error('Invalid DISC OTA record or nonempty tail');
        return flag;
    }
    if (target === 'mac') {
        if (bytes.length !== SLOTS.mac.limit || bytes.every(b => b === 255) || bytes.every(b => b === 0))
            throw new Error('Invalid MAC/calibration backup');
        return;
    }
    if (target === 'userdata') throw new Error('Validate userdata as a complete UBI container');
    if (kernelSize(bytes) !== bytes.length || new DataView(bytes.buffer, bytes.byteOffset).getUint32(24) !== crc32(bytes.subarray(64)))
        throw new Error('Invalid DISC uImage length or payload CRC');
}
