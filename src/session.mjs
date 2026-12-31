// SPDX-License-Identifier: AGPL-3.0-or-later
// One Mask ROM session. Based on SDCR's rescue protocol; no public raw writes.
import {sha256} from '@noble/hashes/sha2.js';
import {bytesToHex} from '@noble/hashes/utils.js';
import {BASE, ENTRY, READBACK, READ_RESCUE, REBOOT_RESCUE, MASK_ROM_RESCUE, POWER_OFF_RESCUE,
    SCAN_RESCUE, WRITE_RESCUE} from './usb.mjs';
import {BLOCK, BATCH, BOOT, MAIN, SLOTS, GROUP_END, NAND_IDS, DEC, JUL, splProfile, splSupports} from './disc.mjs';
import {INTERRUPTED} from './interrupted.mjs';
import {digest, equal, kernelSize, validateImage} from './image.mjs';
import {ubiBlock} from './ubi.mjs';
import {derivativeProfile, patchSpl} from './selector.mjs';
import {PartitionBackup} from './backup.mjs';

const BOOT_POSITIONS = Array.from({length: MAIN - BOOT}, (_, i) => BOOT + i);
const PAIRS = [['recovery', 'recoveryKernel'], ['mainos', 'mainKernel']];
const FLAGS = ['', 'MainOS', 'Recovery', 'Backup', 'erased'];
const FINAL_ACTIONS = {
    reboot: [REBOOT_RESCUE, 'Images verified. Requesting reboot…'],
    poweroff: [POWER_OFF_RESCUE, 'Images verified. Requesting power off…'],
    maskrom: [MASK_ROM_RESCUE, 'Images verified. Requesting a fresh Mask ROM session…'],
};
// In a general installer a site-provided kernel cannot establish board identity.
// Dedicated rescue builds instead bind the complete OTA pair at build time.
const FACTORY_KERNELS = {
    mainKernel: ['74c021b70d2f13c15fb0b66f98fef0e26de49b179466fb448b0a21387a6c8153',
        '1a9484efcb64c391b23910306e867cb628af07e059d0d1ccc13e85269e030ed2'],
    recoveryKernel: ['9561ccb7ad1bd752eb421509847760a5a88d4ccb49c8a75eb6710b1e9aaf9113'],
};
const BLANK = new Uint8Array(BLOCK).fill(255);

function bootDetail(chip, identity) {
    return `NAND ${chip.toString(16).padStart(4, '0')} · SPL SHA-256 ${identity}`;
}

// Always restart the good-block stream at a partition boundary. The marker
// bitmap is relative to the pair, but no partition can borrow its neighbour.
export function positions(key, map, size, includeTail = false) {
    const {start, end, group, label, fixed} = SLOTS[key];
    if (fixed && map.some(byte => byte)) throw new Error(`Bad block at a fixed ${label} address`);
    const indices = [];
    for (let i = start; i < end && (includeTail || indices.length * BLOCK < size); ++i) {
        const n = i - group;
        if (!(map[n >>> 3] & (1 << (n & 7)))) indices.push(i);
    }
    if (indices.length * BLOCK < size) throw new Error(`Not enough good NAND blocks for ${label}`);
    return indices;
}

function blockAt(part, logical, original) {
    const start = logical * BLOCK;
    const chunk = part.image.subarray(start, start + BLOCK);
    if (part.key === 'userdata') {
        const {data, ec} = ubiBlock(chunk.length ? chunk : null, original, part.counters[logical]);
        if (original) part.counters.push(ec);
        return data;
    }
    if (chunk.length === BLOCK) return chunk;
    const padded = BLANK.slice();
    padded.set(chunk);
    return padded;
}

export class Session {
    #rom;
    #kit;
    #progress;
    #report;
    #saveBackup;
    #originals;
    #backup;
    #loaded;
    #started = false;
    #chip = 0;
    #flag;
    #bootHash;
    #anchor;
    #slot = 0;
    #maps = new Map();
    #parts = [];
    #corrections = 0;
    #written = 0;
    #summary = [];
    mayHaveWritten = false;
    verified = false;

    constructor(rom, kit, progress, report, saveBackup, backupDirectory) {
        this.#rom = rom;
        this.#kit = kit;
        this.#progress = progress;
        this.#report = report;
        if (backupDirectory) this.#backup = new PartitionBackup(backupDirectory);
        if (kit.request.stock) {
            this.#saveBackup = saveBackup;
            this.#originals = {};
        }
    }

    async #use(name) {
        if (this.#loaded === name) return;
        await this.#rom.load(ENTRY, this.#kit.programs[name]);
        this.#loaded = name;
    }

    async #step(command, index) {
        const result = await this.#rom.step(command, index, this.#chip);
        if (!this.#chip) {
            if (command !== READ_RESCUE || index !== BOOT) throw new Error('Missing boot identity');
            if (!NAND_IDS.includes(result.chip)) throw new Error(`NAND ${result.chip.toString(16)} not supported by USB`);
            this.#chip = result.chip;
            this.#flag = result.flag;
        }
        if (result.chip !== this.#chip || result.flag !== this.#flag || !FLAGS[result.flag])
            throw new Error('NAND or boot selection changed');
        this.#corrections += result.pe;
        return result;
    }

    async #scan(group) {
        await this.#use('reader');
        await this.#step(SCAN_RESCUE, group);
        const count = GROUP_END.get(group) - group;
        const bytes = await this.#rom.read(READBACK, Math.ceil(count / 32) * 4);
        const markers = bytes.subarray(0, count / BATCH);
        const previous = this.#maps.get(group);
        if (!previous) this.#maps.set(group, markers);
        else if (!equal(previous, markers)) throw new Error('NAND block map changed');
        return markers;
    }

    async *#blocks(indices) {
        for (let first = 0; first < indices.length;) {
            const base = indices[first] & ~(BATCH - 1);
            let end = first, omit = 0xff;
            while (end < indices.length && indices[end] < base + BATCH) {
                omit &= ~(1 << (indices[end++] - base));
            }
            const request = base | (omit << 16);
            await this.#use('reader');
            const status = await this.#step(READ_RESCUE, request);
            const bytes = await this.#rom.read(READBACK, BLOCK * (end - first));
            if (status.pb) {
                if (base >= BOOT && base < MAIN) throw new Error('ECC correction in device identity data');
                await this.#step(READ_RESCUE, request);
                if (!equal(bytes, await this.#rom.read(READBACK, bytes.length)))
                    throw new Error(`Unstable corrected NAND data at index ${base}`);
            }
            for (let i = first; i < end; i++) {
                const offset = (i - first) * BLOCK;
                yield [i, bytes.subarray(offset, offset + BLOCK)];
            }
            first = end;
        }
    }

    async #boot(save = false) {
        const hash = sha256.create();
        let first, erasedTail = true;
        const blocks = this.#blocks(BOOT_POSITIONS);
        for await (const [i, block] of save ? this.#backup.capture('spl', BOOT_POSITIONS, blocks) : blocks) {
            if (!i) first = block;
            else if (!equal(block, BLANK)) erasedTail = false;
            hash.update(block);
        }
        const identity = bytesToHex(hash.digest());
        if (!erasedTail) throw new Error(`Unexpected data after the SPL. ${bootDetail(this.#chip, identity)}`);
        return {first, identity};
    }

    async #matchKernel(key) {
        const {group} = SLOTS[key];
        const kernel = this.#kit.images[key];
        const map = await this.#scan(group);
        if (!this.#kit.request.rescue && kernel && !FACTORY_KERNELS[key].includes(digest(kernel))) return false;
        let count = 0;
        for (let i = 0; i < 64; ++i) if (!(map[i >> 3] & (1 << (i & 7)))) ++count;
        if (count * BLOCK < (kernel?.length ?? BLOCK)) return false;
        let size = kernel?.length;
        if (!kernel) {
            for await (const [, header] of this.#blocks(positions(key, map, BLOCK))) {
                if (!equal(header.subarray(0, 4), Uint8Array.of(0x27, 0x05, 0x19, 0x56))) return false;
                size = kernelSize(header);
            }
            if (size > count * BLOCK) return false;
        }
        const check = sha256.create();
        for await (const [i, block] of this.#blocks(positions(key, map, size))) {
            const bytes = block.subarray(0, size - i * BLOCK);
            if (!i) this.#anchor = sha256(block);
            if (kernel && !equal(bytes, kernel.subarray(i * BLOCK, (i + 1) * BLOCK))) return false;
            if (!kernel) check.update(bytes);
        }
        if (!kernel && !FACTORY_KERNELS[key].includes(bytesToHex(check.digest()))) return false;
        this.#slot = group === MAIN ? 1 : 2;
        return true;
    }

    async #identify() {
        const {splProfiles, images, request} = this.#kit;
        this.#progress('identify', 'Identifying the Disc. No NAND writes.');
        await this.#rom.bootstrap(this.#kit.programs.ddr);
        const {first, identity} = await this.#boot(this.#backup && request.targets.includes('spl'));
        this.#bootHash = sha256(first);
        const detail = bootDetail(this.#chip, identity);
        if (request.nandIds) {
            for (const [root, kernel] of PAIRS) {
                if ((request.targets.includes(root) || request.targets.includes(kernel)) && !request.nandIds[root].includes(this.#chip))
                    throw new Error(`NAND not supported by the selected ${root} kernel. ${detail}`);
            }
        }
        const installed = splProfile(identity, splProfiles);
        let target, replacement;
        if (request.targets.includes('spl')) {
            if (request.selector) {
                replacement = installed;
                target = installed?.custom;
            } else {
                if (images.spl?.length !== BOOT_POSITIONS.length * BLOCK) throw new Error('Invalid replacement SPL size');
                target = digest(images.spl);
                replacement = splProfile(target, splProfiles);
                if (!replacement || target !== request.files.spl?.sha256) throw new Error('Unverified replacement SPL');
            }
        }
        const julyStock = replacement?.date === JUL.date && target === replacement.stock;
        const repairFirst = installed && !splSupports(installed, this.#chip);
        let state, derivative;
        if (installed) {
            state = `${installed.date} ${identity === installed.stock ? 'factory' : 'custom'}`;
            if (replacement && replacement.date < installed.date)
                throw new Error(`Cannot downgrade the SPL from ${installed.date} to ${replacement.date}. ${detail}`);
            if (repairFirst && (installed.date !== DEC.date || !splSupports(JUL, this.#chip)))
                throw new Error(`No compatible SPL repair for this NAND. ${detail}`);
            if (repairFirst && (!julyStock || this.#flag === 4))
                throw new Error(`Incompatible SPL on ${this.#chip.toString(16).toUpperCase()} requires a July factory SPL upgrade and a valid boot selector. ${detail}`);
        } else if (INTERRUPTED.includes(bytesToHex(this.#bootHash))) {
            // Only exact, whole physical block prefixes (including all-erased)
            // qualify. The second anchor must be an entire known stock kernel.
            if (!julyStock)
                throw new Error(`Interrupted SPL. Use stock rescue with the July factory SPL. ${detail}`);
            if (!await this.#matchKernel('mainKernel') && !await this.#matchKernel('recoveryKernel'))
                throw new Error(`Interrupted SPL without a matching stock kernel. ${detail}`);
            state = 'interrupted';
        } else {
            if (request.targets.every(key => PAIRS.some(pair => pair.includes(key))))
                derivative = derivativeProfile(first, this.#chip);
            if (!derivative) throw new Error(`Unknown SPL or partition table. ${detail}`);
            state = `${derivative.date} third-party (preserved)`;
        }
        if (replacement && !splSupports(replacement, this.#chip))
            throw new Error(`Replacement SPL does not support this NAND. ${detail}`);
        this.#summary.push(`NAND ${this.#chip.toString(16).padStart(4, '0')} · initial SPL: ${state} · next boot: ${FLAGS[this.#flag]}`);
        if (this.#flag === 4 && !images.ota) throw new Error('Erased boot selector: an explicit OTA repair is required');
        if (this.#flag === 2 && !images.ota) {
            if (!request.rescue) throw new Error('Recovery is pending. Resolve the pending update before installing firmware.');
            this.#summary.push('Warning: Recovery is pending. The stock updater may run on reboot.');
        }
        if (request.selector && identity === installed.stock) {
            this.#progress('patch', 'Preparing the custom SPL in your browser.');
            // #boot checked every remaining physical block against erased bytes.
            const bytes = new Uint8Array(BOOT_POSITIONS.length * BLOCK);
            bytes.set(first);
            bytes.fill(255, BLOCK);
            images.spl = patchSpl(bytes, request.selector).bytes;
            this.#originals.spl = {bytes, sha256: identity};
        }
        const after = target && target !== identity ? sha256(images.spl.subarray(0, BLOCK)) : undefined;
        return {identity, target, after, repairFirst, derivative};
    }

    async #retained(key, map) {
        // Require an intact counterpart when changing only a kernel or only
        // a filesystem, or when explicitly switching the boot destination.
        for await (const [, header] of this.#blocks(positions(key, map, BLOCK))) {
            const size = key.endsWith('Kernel') ? kernelSize(header) :
                Number(new DataView(header.buffer, header.byteOffset).getBigUint64(40, true));
            if (size < 96 || size > SLOTS[key].limit) throw new Error(`Invalid retained ${key} size`);
            const indices = positions(key, map, size);
            const bytes = new Uint8Array(size);
            for await (const [i, block] of this.#blocks(indices)) {
                if (!i && !equal(header, block)) throw new Error(`Retained ${key} changed`);
                bytes.set(block.subarray(0, size - i * BLOCK), i * BLOCK);
            }
            validateImage(key, bytes);
            return {size, sha256: digest(bytes)};
        }
    }

    async #preflight() {
        const {request, images, otaFlag} = this.#kit;
        this.#progress('scan', 'Checking bad blocks and available space.');
        const needs = new Set(request.targets);
        if (otaFlag) needs.add(otaFlag === 2 ? 'recovery' : 'mainos');
        for (const [root, kernel] of PAIRS) {
            if (needs.has(root) || needs.has(kernel)) {
                needs.add(root);
                needs.add(kernel);
            }
        }
        const scanned = new Set();
        for (const key of ['recovery', 'recoveryKernel', 'userdata', 'mainos', 'mainKernel', 'mac', 'ota']) {
            if (!needs.has(key) && !request.pins[key]) continue;
            const {group, label} = SLOTS[key];
            if (!scanned.has(group)) {
                const map = await this.#scan(group);
                let bad = 0;
                for (let byte of map) for (; byte; byte &= byte - 1) ++bad;
                const name = group === MAIN ? 'MainOS' : group === 0 ? 'Recovery' : label;
                this.#summary.push(`${name}: ${bad} bad blocks skipped.`);
                scanned.add(group);
            }
            const map = this.#maps.get(group);
            const image = request.targets.includes(key) ? images[key] : null;
            const expected = image ? request.files[key] : request.pins[key];
            const part = {key, expected, changes: [], image};
            this.#parts.push(part);
            if (!image && needs.has(key)) {
                part.expected = await this.#retained(key, map);
                // A file pin can include SquashFS alignment padding beyond bytes_used.
                if (expected) {
                    if (expected.size < part.expected.size || (key.endsWith('Kernel') && expected.size !== part.expected.size))
                        throw new Error(`Incompatible retained ${key} size`);
                    part.expected = expected;
                    await this.#readPart(part, map, false);
                }
            } else await this.#readPart(part, map, false);
        }
        if (this.#originals) {
            const keys = Object.keys(this.#originals);
            if (keys.length) {
                this.#progress('backup', 'Saving the original files in this browser.');
                // Unlike a progress observer, a failed backup MUST stop the install.
                await this.#saveBackup(this.#originals);
                this.#summary.push(`Stock backup: ${keys.map(key => SLOTS[key]?.label ?? 'SPL').join(', ')}.`);
            } else this.#summary.push('No matching stock files to back up.');
            this.#originals = undefined;
        }
        for (const group of this.#maps.keys()) await this.#scan(group);
        if (this.#backup) {
            const folder = await this.#backup.finish(request.targets, this.#chip);
            this.#summary.push(`Backup verified: ${folder}`);
        }
        this.#report(this.#summary.join('\n'));
    }

    // First pass: read *all* selected data, including the last page, before
    // authorizing any erase. Only preserve explicitly recognized stock images.
    // Final pass: remap in boot order, compare full padded blocks AND hash the
    // exact unpadded NAND stream independently of the preflight or writer.
    async #readPart(part, map, verify) {
        const {key, image, expected, changes} = part;
        const {label} = SLOTS[key];
        const ubi = key === 'userdata';
        const check = verify || !image;
        const stream = check && sha256.create();
        const current = !verify && key === 'mac' && sha256.create();
        const projected = ubi && !verify && sha256.create();
        let size = expected.size;
        if (ubi) {
            let count = SLOTS.userdata.limit / BLOCK;
            for (let byte of map) for (; byte; byte &= byte - 1) --count;
            if (count < this.#kit.minimumPebs || count * BLOCK < size) throw new Error('Insufficient good blocks for UBI and reserves');
            size = count * BLOCK;
            if (!verify) part.counters = [];
        }
        const stock = !verify && this.#kit.request.stock?.[key];
        const original = stock && new Uint8Array(stock.size);
        // Extending a backup read must never extend the write plan below.
        const save = Boolean(!verify && image && this.#backup);
        const indices = positions(key, map, Math.max(size, stock?.size ?? 0), save);
        const stage = verify ? 'verify' : save ? 'backup' : 'preflight';
        const message = `${verify ? 'Verifying' : save ? 'Backing up' : 'Checking'} ${label}`;
        this.#progress(stage, message, 0, indices.length);
        const blocks = this.#blocks(indices);
        for await (const [i, block] of save ? this.#backup.capture(key, indices, blocks) : blocks) {
            if (check) stream.update(block.subarray(0, size - i * BLOCK));
            if (current) current.update(block);
            if (original && i * BLOCK < stock.size)
                original.set(block.subarray(0, stock.size - i * BLOCK), i * BLOCK);
            if (image && i * BLOCK < size) {
                const data = blockAt(part, i, verify ? undefined : block);
                if (projected) projected.update(data);
                if (!equal(block, data)) {
                    if (key === 'ota' && i) throw new Error('Unexpected nonempty OTA tail');
                    if (verify) throw new Error(`${label} independent readback failed at logical block ${i}`);
                    if (!i && this.#slot && key === (this.#slot === 1 ? 'mainKernel' : 'recoveryKernel'))
                        throw new Error('Kernel identity changed');
                    changes.push({logical: i, index: indices[i], before: sha256(block), after: sha256(data)});
                }
            }
            if ((i + 1) % BATCH === 0 || i + 1 === indices.length)
                this.#progress(stage, message, i + 1, indices.length);
        }
        if (original && digest(original) === stock.sha256)
            this.#originals[key] = {bytes: original, sha256: stock.sha256};
        if (current && bytesToHex(current.digest()) !== expected.currentSha256)
            throw new Error('Current MAC/calibration partition does not match the authorized device state');
        if (projected) part.projectedSha = bytesToHex(projected.digest());
        if (check && bytesToHex(stream.digest()) !== (ubi ? part.projectedSha : expected.sha256))
            throw new Error(`${label} NAND SHA-256 mismatch`);
    }

    async #write(key, index, data, before, after) {
        if (!equal(sha256(data), after)) throw new Error('Image changed after preflight');
        const {start, end} = key === 'spl' ? {start: BOOT, end: BOOT + 1} : SLOTS[key];
        if (index < start || index >= end || !this.#kit.request.targets.includes(key))
            throw new Error('Outside the selected partition');
        // Approval is checked independently by the partition-specific RAM program.
        const bytes = new Uint8Array(144);
        const view = new DataView(bytes.buffer);
        view.setUint32(0, index, true);
        view.setUint32(4, ~index, true);
        view.setUint32(8, this.#flag, true);
        bytes.set(before, 12);
        bytes.set(after, 44);
        bytes.set(this.#bootHash, 76);
        if (this.#slot) bytes.set(this.#anchor, 108);
        view.setUint32(140, this.#slot, true);
        await this.#use(key);
        await this.#rom.sendBlock(data);
        await this.#rom.load(BASE + 64, bytes);
        this.mayHaveWritten = true;
        await this.#step(WRITE_RESCUE, index);
        if (!equal(await this.#rom.read(READBACK, BLOCK), data)) throw new Error(`USB verification failed at index ${index}`);
        ++this.#written;
    }

    async #program(part) {
        const {key, changes} = part;
        if (!changes.length) return;
        const {label, group} = SLOTS[key];
        await this.#scan(group);
        this.#progress('write', `Writing ${label}`, 0, changes.length);
        for (let n = changes.length; n > 0; --n) {
            const {logical, index, before, after} = changes[n - 1];
            if (!logical && changes.length > 1) await this.#scan(group);
            await this.#write(key, index, blockAt(part, logical), before, after);
            if (key === 'ota') this.#flag = this.#kit.otaFlag;
            this.#progress('write', `Writing ${label}`, changes.length - n + 1, changes.length);
        }
        await this.#scan(group);
    }

    async #verifyBoot(expected) {
        this.#progress('verify', 'Verifying the SPL. Keep USB connected.');
        if ((await this.#boot()).identity !== expected) throw new Error('SPL changed during flashing');
    }

    async #programSpl(target, after) {
        this.#progress('write', 'Writing the SPL. Keep USB connected.');
        const spl = this.#kit.images.spl.subarray(0, BLOCK);
        await this.#write('spl', BOOT, spl, this.#bootHash, after);
        if ((await this.#boot()).identity !== target) throw new Error('Independent SPL readback failed');
        this.#bootHash = after;
    }

    async run() {
        if (this.#started) throw new Error('Flash session already used');
        this.#started = true;
        const {identity, target, after, repairFirst, derivative} = await this.#identify();
        await this.#preflight();
        // Recheck the preserved image after backup. Pair writers recheck the
        // unmasked boot approval and erased tail on NAND before each erase.
        if (derivative || repairFirst) await this.#verifyBoot(identity);
        // An incompatible source must be repaired and independently read
        // back before any pair writer can use the new boot approval.
        if (repairFirst) await this.#programSpl(target, after);
        const ota = this.#parts.find(part => part.key === 'ota');
        // If the selector is erased it is the only permitted first operation.
        // Otherwise do not switch boot destination before both slots verify.
        const repair = this.#flag === 4;
        if (repair) {
            await this.#program(ota);
            await this.#readPart(ota, await this.#scan(SLOTS.ota.group), true);
        }
        // Confirm each partition independently before risking the next one.
        for (const part of this.#parts) {
            if (part !== ota || !repair) await this.#program(part);
            await this.#readPart(part, await this.#scan(SLOTS[part.key].group), true);
            if (part.image) this.#summary.push(`${SLOTS[part.key].label}: ${part.changes.length} blocks written, SHA-256 verified.`);
        }
        for (const group of this.#maps.keys()) await this.#scan(group);
        const expected = repairFirst ? target : identity;
        await this.#verifyBoot(expected);
        if (target && target !== expected) await this.#programSpl(target, after);
        this.verified = true;
        this.#report(this.#summary.join('\n'));
        const {afterFlash} = this.#kit.request;
        if (afterFlash !== null) {
            const [command, message] = FINAL_ACTIONS[afterFlash];
            this.#progress(afterFlash, message);
            await this.#step(command, this.#flag);
        }
        return {verified: true, writtenBlocks: this.#written, correctedReads: this.#corrections,
            nand: this.#chip, afterFlash, rebootRequested: afterFlash === 'reboot'};
    }
}
