// SPDX-License-Identifier: AGPL-3.0-or-later
import {sha256} from '@noble/hashes/sha2.js';
import {bytesToHex} from '@noble/hashes/utils.js';
import {BLOCK, BOOT, SLOTS} from './disc.mjs';
import {equal} from './image.mjs';

// The destination is chosen before opening WebUSB. No browser storage,
// automatic downloads or filename supplied by an image enter this path.
export class PartitionBackup {
    #parent;
    #directory;
    #entries = Object.create(null);

    constructor(parent) {
        this.#parent = parent;
    }

    // Tee only the selected pre-erase streams. Save all good blocks even
    // when the old filesystem is larger than its replacement or damaged.
    async *capture(key, indices, blocks) {
        if (!this.#directory) {
            const stamp = new Date().toISOString().slice(0, 19).replaceAll(':', '-') + 'Z';
            this.#directory = await this.#parent.getDirectoryHandle(`DISC-${stamp}-${crypto.randomUUID()}`, {create: true});
        }
        const name = `${key}.mtd`;
        const handle = await this.#directory.getFileHandle(name, {create: true});
        const out = await handle.createWritable();
        const expected = sha256.create();
        let closed = false;
        try {
            for await (const entry of blocks) {
                const [, block] = entry;
                expected.update(block);
                await out.write(block);
                yield entry;
            }
            await out.close();
            closed = true;
        } finally {
            if (!closed) await out.abort();
        }
        const file = await handle.getFile();
        const actual = sha256.create();
        const reader = file.stream().getReader();
        for (;;) {
            const {done, value} = await reader.read();
            if (done) break;
            actual.update(value);
        }
        const hash = expected.digest();
        if (file.size !== indices.length * BLOCK || !equal(hash, actual.digest()))
            throw new Error(`${name} backup readback failed`);
        const start = key === 'spl' ? BOOT : SLOTS[key].start;
        this.#entries[key] = {name, size: file.size, sha256: bytesToHex(hash), blocks: indices.map(i => i - start)};
    }

    // Write the manifest last. A partial set is never a completed backup.
    async finish(targets, chip) {
        if (!targets.every(key => this.#entries[key])) throw new Error('Incomplete partition backup');
        const manifest = {nand: chip.toString(16).padStart(4, '0'), blockSize: BLOCK, partitions: this.#entries};
        const text = JSON.stringify(manifest, null, 2) + '\n';
        const handle = await this.#directory.getFileHandle('manifest.json', {create: true});
        const out = await handle.createWritable();
        try {
            await out.write(text);
            await out.close();
        } catch (error) {
            await out.abort();
            throw error;
        }
        if (await (await handle.getFile()).text() !== text) throw new Error('Backup manifest readback failed');
        return this.#directory.name;
    }
}
