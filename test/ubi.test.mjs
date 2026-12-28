// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import {before, test} from 'node:test';
import {ubiFixture} from './ubi-fixture.mjs';
import {crc32} from '../src/image.mjs';
import {ubiBlock, validateUbi} from '../src/ubi.mjs';

const PEB = 131072, PAGE = 2048, DATA = 4096, LEB = PEB - DATA;
const SB = PEB * 2 + DATA, MASTER = SB + PEB;
const crc = bytes => ~crc32(bytes) >>> 0;
let image, fixed;

before(() => {
    image = ubiFixture();
    fixed = ubiFixture('user_data', 'vol_size=32MiB');
});

function repair(bytes, start, n = 64) {
    bytes.writeUInt32BE(crc(bytes.subarray(start, start + n - 4)), start + n - 4);
}
function repairNode(bytes, pos) {
    bytes.writeUInt32LE(crc(bytes.subarray(pos + 8, pos + bytes.readUInt32LE(pos + 16))), pos + 4);
}
function reject(edit, pattern) {
    const bytes = Buffer.from(image);
    edit(bytes);
    assert.throws(() => validateUbi(bytes), pattern);
}

test('validates compact mkfs images and accounts for expansion, reserved PEBs and bad block pool', () => {
    const minimum = validateUbi(Buffer.concat([Buffer.alloc(7), image]).subarray(7));
    assert.ok(minimum > image.length / PEB + 44 && minimum < 664);
    assert.equal(validateUbi(fixed), Math.ceil((32 << 20) / LEB) + 44);
    assert.throws(() => validateUbi(image.subarray(0, -1)), /complete/);
    assert.throws(() => validateUbi(image.subarray(0, -PEB)), /LEB counts/);
    assert.throws(() => validateUbi(image.subarray(SB, SB + 5 * PEB)), /EC/);
});

test('rejects invalid headers, foreign geometry, mixed sequence and duplicate LEBs even with new CRCs', () => {
    reject(b => b[PEB + 12] ^= 1, /EC/);
    reject(b => b[PAGE + 60] ^= 1, /VID/);
    reject(b => { b.writeUInt32BE(512, 16); repair(b, 0); }, /geometry/);
    reject(b => { b.writeUInt32BE(2, 24); repair(b, 0); }, /sequence/);
    reject(b => { b.writeUInt32BE(0, 3 * PEB + PAGE + 12); repair(b, 3 * PEB + PAGE); }, /order/);
    reject(b => { b[PAGE + 5] = 2; repair(b, PAGE); }, /VID/);
});

test('requires complete matching layout tables with one healthy volume that can fit', () => {
    reject(b => b[DATA + 16] ^= 1, /copies/);
    function both(edit, pattern) {
        reject(b => {
            edit(b);
            b.copy(b, PEB + DATA, DATA, PEB);
        }, pattern);
    }
    both(b => b[DATA + 171] ^= 1, /table CRC/);
    for (const offset of [13, 16, 144]) both(b => {
        b[DATA + offset] ^= 1;
        repair(b, DATA, 172);
    }, /dynamic|insufficient/);
    both(b => b.copy(b, DATA + 172, DATA, DATA + 172), /additional/);
    both(b => { b.writeUInt32BE(650, DATA); repair(b, DATA, 172); }, /exceed/);
    both(b => { b.writeUInt32BE(2, DATA); repair(b, DATA, 172); }, /counts/);
});

test('checks both masters, area bounds, commit and referenced UBIFS file nodes', () => {
    for (const pos of [SB, MASTER, MASTER + PEB, MASTER + 2 * PEB]) reject(b => b[pos + 8] ^= 1, /node or CRC/);
    for (const [offset, value] of [[32, 512], [36, 129024], [40, 4], [44, 0xffffffff], [60, 0xffffffff], [80, 5]]) {
        reject(b => { b.writeUInt32LE(value, SB + offset); repairNode(b, SB); }, /geometry|counts/);
    }
    reject(b => { b[MASTER + 24] ^= 1; repairNode(b, MASTER); }, /masters/);
    reject(b => {
        for (const pos of [MASTER, MASTER + PEB]) {
            b.writeUInt32LE(0xffffffff, pos + 52);
            repairNode(b, pos);
        }
    }, /tree reference/);
    reject(b => {
        const pos = b.indexOf('test data\n');
        assert.ok(pos > MASTER + PEB);
        b[pos] ^= 1;
    }, /node or CRC/);
});

test('preserves physical wear, skips identical content and replays without reading the device', () => {
    const template = image.subarray(0, PEB), original = Buffer.from(template);
    original.writeBigUInt64BE(123n, 8);
    repair(original, 0);
    const unchanged = ubiBlock(template, original);
    assert.equal(unchanged.ec, 123);
    assert.deepEqual(Buffer.from(unchanged.data), original);
    original[DATA] ^= 1;
    const planned = ubiBlock(template, original);
    assert.equal(planned.ec, 124);
    assert.deepEqual(ubiBlock(template, null, planned.ec), planned);
    const expected = Buffer.from(template);
    expected.writeBigUInt64BE(124n, 8);
    repair(expected, 0);
    assert.deepEqual(Buffer.from(planned.data), expected);
    assert.equal(template.readBigUInt64BE(8), 14n);
    assert.equal(original.readBigUInt64BE(8), 123n);
    original[60] ^= 1;
    assert.equal(ubiBlock(template, original).ec, 1);
    original.writeBigUInt64BE(0x7fffffffn, 8);
    repair(original, 0);
    assert.throws(() => ubiBlock(template, original), /overflow/);
    assert.throws(() => ubiBlock(template, null, 0xffffffff), /overflow/);
});

test('removes stale tail VIDs and data without repeatedly erasing spare blocks', () => {
    const stale = image.subarray(0, PEB);
    const spare = ubiBlock(null, stale);
    assert.equal(spare.ec, 15);
    assert.deepEqual(ubiBlock(null, undefined, spare.ec), spare);
    assert.deepEqual(ubiBlock(null, spare.data), spare);
    assert.ok(spare.data.subarray(64).every(byte => byte === 255));
    const v = new DataView(spare.data.buffer);
    assert.equal(v.getUint32(24), 0);
    assert.equal(v.getUint32(60), crc(spare.data.subarray(0, 60)));
    const blank = new Uint8Array(PEB).fill(255);
    const planned = ubiBlock(null, blank);
    assert.deepEqual(planned.data, blank);
    assert.deepEqual(ubiBlock(null, null, planned.ec), planned);
});
