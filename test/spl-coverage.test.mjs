// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import test from 'node:test';
import {NAND_MATRIX} from '../src/boot-matrix.mjs';
import {DEC, JUL} from '../src/disc.mjs';

// A kernel registration is not a promise that this bootloader can read the chip.
for (const [family, capture, bit] of [[DEC, process.env.SPL_STOCK_DEC, 1], [JUL, process.env.SPL_STOCK, 2]]) {
    test(`SPL ${family.date}: only permit NAND IDs and cache widths in the actual factory table`,
        {skip: !capture}, async () => {
            const boot = await readFile(capture);
            assert.equal(createHash('sha256').update(boot).digest('hex'), family.stock);
            const widths = new Map();
            for (let pos = 0x3e50; pos < boot.readUInt16LE(12); pos += 12) {
                if (boot.readUInt16LE(pos) !== 2048) continue;
                const vendor = boot.readUInt16LE(pos + 2), device = boot.readUInt16LE(pos + 4);
                // Multi-byte device IDs cannot match the DISC's two-byte READID.
                if (vendor > 255 || device > 255) continue;
                const id = (vendor << 8) | device;
                assert.ok(!widths.has(id), 'ambiguous READID');
                widths.set(id, boot.readUInt16LE(pos + 6) & 3);
            }
            const table = await readFile(new URL('../device/nand_profiles.h', import.meta.url), 'utf8');
            const supported = new Set();
            for (const [, fields] of table.matchAll(/^NAND\(([^)]+)\)/gm)) {
                const [id, , , , , address] = fields.split(',').map(Number);
                if (widths.get(id) === address) supported.add(id);
            }
            const allowed = Object.keys(NAND_MATRIX).map(Number).filter(id => NAND_MATRIX[id] & bit);
            assert.deepEqual(new Set(allowed), supported);
        });
}
