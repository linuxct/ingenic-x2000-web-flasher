// SPDX-License-Identifier: AGPL-3.0-or-later
import {BLOCK} from './disc.mjs';
import {crc32, equal} from './image.mjs';

// Linux ubi-media.h (big endian) and ubifs-media.h (little endian).
const PAGE = 2048, DATA = 2 * PAGE, LEB = BLOCK - DATA;
const PEBS = (83 << 20) / BLOCK;
// Layout pair, wear leveling, atomic LEB change, then Linux 4.4's default
// 20 bad PEBs per 1024 across the *whole* 256 MiB chip, not just mtd7.
const RESERVE = 2 + 1 + 1 + 40;
const EC_MAGIC = 0x55424923, VID_MAGIC = 0x55424921;
const MAX_EC = 0x7fffffff, ERASED = 0xffffffff;
const view = b => new DataView(b.buffer, b.byteOffset, b.byteLength);
const crc = b => ~crc32(b) >>> 0;

function check(ok, message) {
    if (!ok) throw new Error(`Userdata UBI: ${message}`);
}

function filled(bytes, start, end, value) {
    for (let i = start; i < end; i++) if (bytes[i] !== value) return false;
    return true;
}

function hasEC(block, v) {
    return v.getUint32(0) === EC_MAGIC && block[4] === 1 && crc(block.subarray(0, 60)) === v.getUint32(60);
}

function checkEC(block, v) {
    check(hasEC(block, v) && v.getBigUint64(8) <= BigInt(MAX_EC) && v.getUint32(16) === PAGE &&
        v.getUint32(20) === DATA && filled(block, 5, 8, 0) && filled(block, 28, 60, 0),
        'invalid EC header, geometry or CRC');
}

// A fresh ubinize image has no copied LEBs, journal of remappings or VID
// sequence numbers. Accept only the layout pair followed by volume 0 in order.
export function validateUbi(bytes) {
    check(bytes instanceof Uint8Array && bytes.length % BLOCK === 0 && bytes.length >= 5 * BLOCK &&
        bytes.length <= PEBS * BLOCK, 'expected a complete 128 KiB PEB ubinize image');
    const sequence = view(bytes).getUint32(24);
    for (let i = 0; i < bytes.length / BLOCK; i++) {
        const block = bytes.subarray(i * BLOCK, (i + 1) * BLOCK), v = view(block);
        checkEC(block, v);
        check(v.getUint32(24) === sequence, 'mixed image sequences');
        check(filled(block, 64, PAGE, 255) && filled(block, PAGE + 64, DATA, 255), 'unexpected header padding');
        const layout = i < 2;
        check(v.getUint32(PAGE) === VID_MAGIC && v.getUint32(PAGE + 4) === (layout ? 0x01010005 : 0x01010000) &&
            v.getUint32(PAGE + 8) === (layout ? 0x7fffefff : 0) && v.getUint32(PAGE + 12) === (layout ? i : i - 2) &&
            filled(block, PAGE + 16, PAGE + 60, 0) && crc(block.subarray(PAGE, PAGE + 60)) === v.getUint32(PAGE + 60),
            'invalid VID, LEB order or CRC');
    }

    const table = bytes.subarray(DATA, BLOCK), v = view(table);
    check(equal(table, bytes.subarray(BLOCK + DATA, 2 * BLOCK)), 'layout copies disagree');
    for (let p = 0; p < 128 * 172; p += 172) {
        check(crc(table.subarray(p, p + 168)) === v.getUint32(p + 168), 'volume table CRC mismatch');
        if (p) check(filled(table, p, p + 168, 0), 'unexpected additional volume');
    }
    const n = v.getUint16(14), reserved = v.getUint32(0);
    check((n === 8 || n === 9) && ['userdata', 'user_data'].includes(String.fromCharCode(...table.subarray(16, 16 + n))) &&
        v.getUint32(4) === 1 && v.getUint32(8) === 0 && v.getUint16(12) === 0x0100 && table[144] <= 1 &&
        filled(table, 16 + n, 144, 0) && filled(table, 145, 168, 0) && filled(table, 128 * 172, LEB, 255),
        'expected a single healthy dynamic userdata volume');
    const required = validateUbifs(bytes, reserved, table[144] === 1) + RESERVE;
    check(required <= PEBS, 'volume and UBI reserves exceed the partition');
    return required;
}

function validateUbifs(bytes, reserved, autoresize) {
    const v = view(bytes), count = bytes.length / BLOCK - 2;
    const leb = num => (num + 2) * BLOCK + DATA;
    const u16 = p => v.getUint16(p, true);
    const u32 = p => v.getUint32(p, true);
    const u64 = p => v.getBigUint64(p, true);
    function node(pos, type, len) {
        check(u32(pos) === 0x06101831 && u32(pos + 16) === len && u32(pos + 20) === type &&
            crc(bytes.subarray(pos + 8, pos + len)) === u32(pos + 4), 'invalid UBIFS node or CRC');
    }

    const sb = leb(0), master = leb(1), other = leb(2);
    node(sb, 6, 4096);
    const max = u32(sb + 44), log = u32(sb + 56), lpt = u32(sb + 60), orphans = u32(sb + 64);
    const firstLpt = 3 + log, firstMain = firstLpt + lpt + orphans, fanout = u32(sb + 72);
    check(u32(sb + 24) === 0 && !(u32(sb + 28) & ~6) && u32(sb + 32) === PAGE && u32(sb + 36) === LEB &&
        [3, 4].includes(u32(sb + 80)) && u32(sb + 84) <= 2 && u32(sb + 124) === 0 &&
        u32(sb + 104) >= 1 && u32(sb + 104) <= 1e9, 'unsupported UBIFS format or geometry');
    check(log >= 2 && lpt >= 2 && orphans >= 1 && firstMain + 3 <= count && count === u32(sb + 40) &&
        count <= reserved && count <= max && max <= 2048 && u32(sb + 68) === 1 && fanout >= 3 &&
        28 + 20 * fanout <= LEB && u32(sb + 76) <= Math.max(256, max - firstMain), 'invalid UBIFS area or LEB counts');

    // mkfs emits only populated LEBs. Linux expands the filesystem up to
    // min(volume size, max_leb_cnt) before checking journal and area limits.
    const journal = u64(sb + 48), pool = u64(sb + 96);
    check(journal >= BigInt(3 * LEB) && journal <= BigInt(PEBS * LEB) && pool <= BigInt(PEBS * LEB),
        'invalid UBIFS journal or reserve');
    const min = firstMain + Math.max(9, Math.ceil(Number(journal) / LEB), Math.ceil(Number(pool) / LEB));
    check(max >= min && (autoresize || reserved >= min), 'insufficient UBIFS space; check vol_size or autoresize');

    node(master, 7, 512);
    node(other, 7, 512);
    const m = off => u32(master + off);
    const main = num => num >= firstMain && num < count;
    const inLpt = off => m(off) >= firstLpt && m(off) < firstLpt + lpt && m(off + 4) < LEB;
    // The two freshly generated masters differ in sequence number and CRC.
    check(equal(bytes.subarray(master + 24, master + 512), bytes.subarray(other + 24, other + 512)) &&
        m(40) === 2 && m(44) === 3 && m(164) === count && u64(master + 32) === 0n &&
        u64(master + 8) > 0n && u64(other + 8) === u64(master + 8) + 1n &&
        filled(bytes, master + PAGE, master + LEB, 255) && filled(bytes, other + PAGE, other + LEB, 255),
        'expected two clean, matching mkfs UBIFS masters');
    check(main(m(60)) && main(m(64)) && m(68) <= LEB && m(68) % PAGE === 0 && main(m(152)) &&
        inLpt(120) && inLpt(128) && m(132) % PAGE === 0 && inLpt(136) && (!(u32(sb + 28) & 2) || inLpt(144)) &&
        m(156) + m(160) < count - firstMain && m(160) > 0, 'invalid UBIFS master references');
    node(leb(3), 10, 32);
    check(u64(leb(3) + 24) === 0n, 'unexpected UBIFS log commit');

    // Dynamic VID headers do not checksum their payloads. Validate reachable
    // index and file nodes too. Bound both recursion and repeated references.
    let budget = (count - firstMain) * LEB, root = false;
    function visit(num, offset, length, level) {
        check(main(num) && !(offset % 8) && length >= 48 && offset + length <= LEB &&
            (budget -= length) >= 0, 'invalid UBIFS tree reference');
        const pos = leb(num) + offset;
        if (level < 0) {
            const type = bytes[pos + 20];
            check(type <= 3 && length <= 4256 && (type !== 0 || (length >= 160 && length === 160 + u32(pos + 112))) &&
                (type !== 1 || (u32(pos + 40) <= 4096 && u16(pos + 44) <= 2)) &&
                (type < 2 || (length >= 57 && length === 57 + u16(pos + 50))), 'invalid UBIFS file node');
            node(pos, type, length);
            if (type === 0 && u32(pos + 24) === 1) root = (u32(pos + 104) & 0xf000) === 0x4000;
            return;
        }
        node(pos, 9, length);
        const children = u16(pos + 24), depth = u16(pos + 26);
        check(children && children <= fanout && length === 28 + 20 * children && depth < 32 &&
            (level === undefined || depth === level), 'invalid UBIFS index');
        for (let p = pos + 28; p < pos + length; p += 20) visit(u32(p), u32(p + 4), u32(p + 8), depth - 1);
    }
    visit(m(48), m(52), m(56));
    check(root, 'missing UBIFS root directory');
    return Math.max(min, reserved);
}

// On preflight, derive a physical PEB's wear count once. Rebuild exactly the
// same bytes for commit/readback from the saved number, never a new NAND read.
export function ubiBlock(template, original, ec) {
    const isBlock = b => b instanceof Uint8Array && b.length === BLOCK;
    check(template === null || isBlock(template), 'expected one template PEB');
    if (template) checkEC(template, view(template));
    if (ec === undefined) {
        check(isBlock(original), 'expected one original PEB');
        if (!template && filled(original, 0, BLOCK, 255)) return {data: original, ec: ERASED};
    } else if (!template && ec === ERASED) return {data: new Uint8Array(BLOCK).fill(255), ec};

    const data = template ? new Uint8Array(template) : new Uint8Array(BLOCK);
    const v = view(data);
    if (!template) {
        // EC-only spare; zero is the neutral UBI image sequence. Do not retain
        // an old VID, volume data or a sequence from a previous installation.
        data.fill(255, 64);
        v.setUint32(0, EC_MAGIC);
        data[4] = 1;
        v.setUint32(16, PAGE);
        v.setUint32(20, DATA);
    }
    if (ec === undefined) {
        const old = view(original);
        ec = hasEC(original, old) ? Number(old.getBigUint64(8)) : 0;
        check(ec <= MAX_EC, 'existing erase counter overflow');
        v.setBigUint64(8, BigInt(ec));
        v.setUint32(60, crc(data.subarray(0, 60)));
        if (equal(data, original)) return {data, ec};
        ec++;
    }
    check(Number.isInteger(ec) && ec >= 0 && ec <= MAX_EC, 'erase counter overflow');
    v.setBigUint64(8, BigInt(ec));
    v.setUint32(60, crc(data.subarray(0, 60)));
    return {data, ec};
}
