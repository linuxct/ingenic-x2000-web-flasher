// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import {test} from 'node:test';
import {createHash} from 'node:crypto';
import {openAsBlob, readFileSync} from 'node:fs';
import {mkdir, mkdtemp, open, rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DEC, MAR, JUL, SPL_PROFILES} from '../src/disc.mjs';
import {patchSpl} from '../src/selector.mjs';
import {crc32, validateImage} from '../src/image.mjs';
import {Session, positions} from '../src/session.mjs';
import {BASE, ENTRY, READBACK, READ_RESCUE, SCAN_RESCUE, WRITE_RESCUE, REBOOT_RESCUE,
    MASK_ROM_RESCUE, POWER_OFF_RESCUE} from '../src/usb.mjs';
import {validateUbi} from '../src/ubi.mjs';
import {ubiFixture} from './ubi-fixture.mjs';
import {filesystem} from './filesystem.mjs';

const BLOCK = 131072, BOOT = 264;
const image = value => new Uint8Array(BLOCK).fill(value);
const blank = image(255);
const hash = data => new Uint8Array(createHash('sha256').update(data).digest());
const hex = data => createHash('sha256').update(data).digest('hex');
const bounds = {recoveryKernel: [0, 64], recovery: [64, 264], spl: [264, 265], mainKernel: [280, 344],
    mainos: [344, 1368], ota: [1368, 1369], mac: [1376, 1384], userdata: [1384, 2048]};
const groups = {0: 264, 280: 1368, 1368: 1376, 1376: 1384, 1384: 2048};

function kernel(value, blocks = 1) {
    const bytes = new Uint8Array(blocks * BLOCK).fill(value);
    const header = new DataView(bytes.buffer);
    [0x27051956, 0, 0, bytes.length - 64, 0x80f00000, 0x80f00000, crc32(bytes.subarray(64)), 0x05050200]
        .forEach((word, i) => header.setUint32(4 * i, word));
    header.setUint32(4, crc32(bytes.subarray(0, 64)));
    return bytes;
}
function record(flag) {
    const data = new Uint8Array(8 * BLOCK).fill(255);
    if (flag !== 4) data.set(new TextEncoder().encode(['', 'ota:kernel', 'ota:kernel2', 'ota:backup'][flag].padEnd(256)));
    return data;
}

// Independent, sparse ROM peer. Decode the actual little-endian approval and
// check scope, identities and complete preimages rather than echoing writes.
class Model {
    chip = 0xc892;
    writes = [];
    scans = [];
    reads = [];
    bad = new Set();
    blocks = new Map();
    batch = new Uint8Array(8 * BLOCK);
    action;
    setFlag(flag) {
        this.flag = flag;
        this.blocks.set(1368, record(flag).slice(0, BLOCK));
    }
    async bootstrap(ddr) { assert.equal(ddr, 'ddr'); }
    async load(at, payload) {
        if (at === ENTRY) this.probe = payload;
        else {
            assert.equal(at, BASE + 64);
            assert.equal(payload.length, 144);
            this.approval = payload;
        }
    }
    async sendBlock(data) { this.incoming = data; }
    async step(command, index, chip) {
        const flag = this.flag;
        assert.equal(chip, this.reads.length ? this.chip : 0);
        assert.equal(this.action, undefined);
        let pb = 0;
        if (command !== WRITE_RESCUE) assert.equal(this.probe, 'reader');
        if ([REBOOT_RESCUE, MASK_ROM_RESCUE, POWER_OFF_RESCUE].includes(command)) {
            assert.equal(index, flag);
            this.action = command;
            this.onAction?.();
        } else if (command === SCAN_RESCUE) {
            assert.ok(groups[index]);
            this.scans.push(index);
            this.onScan?.(index);
            this.batch.fill(0, 0, 136);
            for (const bad of this.bad) if (bad >= index && bad < groups[index])
                this.batch[(bad - index) >> 3] |= 1 << (bad & 7);
        } else if (command === READ_RESCUE) {
            const base = index & 0xffff, omit = index >>> 16;
            assert.ok(base < 2048 && !(base % 8) && omit < 255);
            if (base >= 264 && base < 280) assert.equal(omit, 0);
            let n = 0;
            for (let bit = 0; bit < 8; ++bit) {
                if (omit & (1 << bit)) continue;
                const pos = base + bit;
                assert.ok(!this.bad.has(pos), `read of marked block ${pos}`);
                this.reads.push(pos);
                this.onRead?.(pos);
                if (pos === this.corrected) pb |= 1 << n;
                this.batch.set(this.blocks.get(pos) ?? blank, n++ * BLOCK);
            }
        } else {
            assert.equal(command, WRITE_RESCUE);
            const [start, end] = bounds[this.probe];
            assert.ok(index >= start && index < end && !this.bad.has(index), `out-of-scope write ${index}`);
            const v = new DataView(this.approval.buffer);
            assert.equal(v.getUint32(0, true), index);
            assert.equal(v.getInt32(4, true), ~index);
            assert.equal(v.getUint32(8, true), flag);
            assert.deepEqual(this.approval.slice(12, 44), hash(this.blocks.get(index) ?? blank));
            assert.deepEqual(this.approval.slice(44, 76), hash(this.incoming));
            assert.deepEqual(this.approval.slice(76, 108), hash(this.blocks.get(BOOT)));
            const slot = v.getUint32(140, true);
            if (slot) {
                let anchor = slot === 1 ? 280 : 0;
                while (this.bad.has(anchor)) ++anchor;
                assert.notEqual(index, anchor);
                assert.deepEqual(this.approval.slice(108, 140), hash(this.blocks.get(anchor)));
            }
            this.writes.push(index);
            this.blocks.set(index, this.incoming.slice());
            if (index === 1368) this.flag = this.incoming[10] === 50 ? 2 : this.incoming[4] === 98 ? 3 : 1;
            this.batch.set(this.incoming);
            this.onWrite?.(index);
        }
        return {flag, chip: this.chip, pb, pe: Number(Boolean(pb))};
    }
    async read(at, n) {
        assert.equal(at, READBACK);
        return this.batch.slice(0, n);
    }
}

// No firmware in public CI. The private kit substitutes only the three pairs
// of complete identities; interrupted states always use the reviewed table.
function modelSpl({date, bit}, value) {
    const stock = new Uint8Array(16 * BLOCK).fill(255);
    stock.fill(value, 0, 0x6000);
    const custom = stock.slice();
    custom[0x2940] ^= 1;
    return {stock, custom, profile: {date, bit, stock: hex(stock), custom: hex(custom)}};
}
const dec = modelSpl(DEC, 1), mar = modelSpl(MAR, 2), jul = modelSpl(JUL, 3);
const models = [dec, mar, jul];
const captures = [[DEC, process.env.SPL_STOCK_DEC], [MAR, process.env.SPL_STOCK_MAR], [JUL, process.env.SPL_STOCK]];

function setup(targets, extra = {}) {
    const device = new Model();
    const {stock, custom} = jul;
    const images = {};
    for (const key of targets) {
        if (key === 'userdata') images[key] = ubiFixture();
        else if (key === 'spl') images[key] = stock;
        else if (key === 'ota') images[key] = record(3);
        else if (key === 'mac') images[key] = new Uint8Array(8 * BLOCK).fill(255);
        else if (key.endsWith('Kernel')) images[key] = kernel(key === 'mainKernel' ? 5 : 6);
        else images[key] = image(key === 'mainos' ? 7 : 4);
    }
    if (images.mac) images.mac[1] = 0x55;
    Object.assign(images, extra);
    const files = Object.fromEntries(Object.entries(images).map(([k, v]) => [k, {size: v.length, sha256: hex(v)}]));
    if (images.mac) files.mac.currentSha256 = hex(record(4));
    const request = {targets, files, afterFlash: 'reboot', pins: {}};
    const programs = Object.fromEntries(['ddr', 'reader', ...targets].map(k => [k, k]));
    const kit = {request, programs, images, splProfiles: models.map(v => v.profile),
        otaFlag: images.ota && validateImage('ota', images.ota), minimumPebs: images.userdata && validateUbi(images.userdata)};
    device.blocks.set(BOOT, custom.slice(0, BLOCK));
    device.setFlag(1);
    const reports = [];
    const session = new Session(device, kit, () => {}, text => reports.push(text));
    return {session, device, kit, reports, stock, custom};
}

// Exercise the streaming directory contract on disk, including independent
// reads after close. The fixture never exposes a real USB device.
async function destination(t, fault) {
    const root = await mkdtemp(join(tmpdir(), 'disc-backup-'));
    t.after(() => rm(root, {force: true, recursive: true}));
    return {
        async getDirectoryHandle(name) {
            this.path = join(root, name);
            await mkdir(this.path);
            const directory = this.path;
            return {name, async getFileHandle(file) {
                const path = join(directory, file);
                return {
                    async createWritable() {
                        const fd = await open(path, 'wx');
                        return {
                            write: data => fd.writeFile(data),
                            abort: () => fd.close(),
                            async close() {
                                await fd.close();
                                if (fault === 'full') throw new Error('Disk full');
                            },
                        };
                    },
                    getFile() {
                        if (fault !== file) return openAsBlob(path);
                        const changed = readFileSync(path);
                        changed[changed.length - 1] ^= 1;
                        return new Blob([changed]);
                    },
                };
            }};
        },
    };
}

test('backups capture the old image, not its replacement, and never extend the write set', async t => {
    const {device, kit, custom} = setup(['recovery', 'spl']);
    device.blocks.set(0, kernel(7)); // retained kernel is validated, never backed up or written
    for (let i = 64; i < BOOT; i++) if (i !== 65 && i !== 263) device.bad.add(i);
    device.blocks.set(65, image(2));
    device.blocks.set(263, image(9));
    const dir = await destination(t);
    const session = new Session(device, kit, () => {}, () => {}, undefined, dir);
    device.onWrite = () => {
        const manifest = JSON.parse(readFileSync(join(dir.path, 'manifest.json')));
        assert.deepEqual(Object.keys(manifest.partitions).sort(), ['recovery', 'spl']);
        assert.deepEqual(manifest.partitions.recovery.blocks, [1, 199]);
        assert.equal(manifest.partitions.spl.sha256, hex(custom));
        const old = Buffer.concat([image(2), image(9)]);
        assert.equal(manifest.partitions.recovery.sha256, hex(old));
        assert.deepEqual(readFileSync(join(dir.path, 'recovery.mtd')), old);
    };
    const result = await session.run();
    assert.deepEqual(device.writes, [65, BOOT]);
    assert.deepEqual(device.blocks.get(263), image(9));
    assert.equal(result.verified, true);
    assert.equal(device.action, REBOOT_RESCUE);
});

for (const fault of ['full', 'recovery.mtd', 'manifest.json']) test(`backup failure (${fault}) blocks all erases`, async t => {
    const {device, kit} = setup(['recovery', 'recoveryKernel']);
    for (let i = 1; i < BOOT; i++) if (i !== 64) device.bad.add(i);
    const session = new Session(device, kit, () => {}, () => {}, undefined, await destination(t, fault));
    const reason = {full: /Disk full/, 'recovery.mtd': /recovery\.mtd backup readback failed/,
        'manifest.json': /Backup manifest readback failed/};
    await assert.rejects(session.run(), reason[fault]);
    assert.equal(session.mayHaveWritten, false);
    assert.deepEqual(device.writes, []);
    assert.equal(device.action, undefined);
});

function recoverySetup(save, selector, path) {
    const targets = ['recovery', 'recoveryKernel'];
    if (selector) targets.push('spl');
    const {device, kit} = setup(targets);
    const original = new Uint8Array(BLOCK + 13).fill(22);
    const originalKernel = kernel(23);
    device.bad.add(64);
    device.blocks.set(65, original.slice(0, BLOCK));
    device.blocks.set(66, image(22));
    device.blocks.set(0, originalKernel);
    kit.request.stock = {recovery: {size: original.length, sha256: hex(original)},
        recoveryKernel: {size: originalKernel.length, sha256: hex(originalKernel)}};
    if (selector) {
        const boot = readFileSync(path);
        kit.splProfiles = SPL_PROFILES;
        kit.request.selector = selector;
        delete kit.request.files.spl;
        delete kit.images.spl;
        device.blocks.set(BOOT, Uint8Array.from(boot.subarray(0, BLOCK)));
    }
    const session = new Session(device, kit, () => {}, () => {}, save);
    return {device, kit, session, original, originalKernel};
}

test('Recovery alone preserves recognized stock streams before writing, without touching the bootloader', async () => {
    let saved;
    const {device, session, original} = recoverySetup(async parts => {
        assert.deepEqual(device.writes, []);
        saved = parts;
    });
    device.blocks.get(0)[127] ^= 1;
    device.setFlag(3);
    await session.run();
    assert.deepEqual(saved, {recovery: {bytes: original, sha256: hex(original)}});
    assert.deepEqual(device.writes, [65, 0]);
    assert.deepEqual(device.blocks.get(66), image(22));
    assert.equal(device.flag, 3);
    assert.equal(device.action, REBOOT_RESCUE);
});

test('a failed local backup stops before either Recovery erase', async () => {
    const {device, session} = recoverySetup(async () => { throw new Error('No storage'); });
    await assert.rejects(session.run(), /No storage/);
    assert.deepEqual(device.writes, []);
    assert.equal(device.action, undefined);
});

// Independent bit-at-a-time ROM checksum to reseal privately supplied
// examples, including lookalikes whose CRCs are valid but layout is not.
function reseal(first) {
    function checksum(start, end) {
        let crc = 0;
        for (let i = start; i < end; i++) for (let bit = 7; bit >= 0; --bit) {
            const feedback = (crc >> 6) ^ ((first[i] >> bit) & 1);
            crc = ((crc << 1) & 127) ^ (feedback ? 9 : 0);
        }
        return crc;
    }
    first[9] = checksum(0x800, first[12] | first[13] << 8);
    first[14] = checksum(0x100, 0x200);
    first[15] = checksum(0, 15);
}

function thirdParty(path) {
    const first = Uint8Array.from(readFileSync(path).subarray(0, BLOCK));
    first[0x1900] ^= 1; // deliberately outside SDCR's selector patch window
    reseal(first);
    return first;
}

const full = ['recovery', 'recoveryKernel', 'mainos', 'mainKernel', 'spl'];
for (const [profile, path] of captures) {
    const stock = {skip: !path};
    test(`third-party ${profile.date} survives generic and stock pair installs`, stock, async () => {
        const boot = thirdParty(path);
        for (const rescue of [false, true]) {
            const {device, kit, session, reports} = setup(rescue ? full.slice(0, 4) : ['mainos']);
            kit.splProfiles = SPL_PROFILES;
            kit.request.rescue = rescue;
            device.chip = profile === DEC ? 0xc892 : 0xe5b2;
            device.blocks.set(BOOT, boot);
            device.blocks.set(280, kernel(3));
            await session.run();
            assert.deepEqual(device.writes, rescue ? [64, 0, 344, 280] : [344]);
            assert.equal(hex(device.blocks.get(BOOT)), hex(boot));
            assert.ok(reports.at(-1).includes(`${profile.date} third-party (preserved)`));
            assert.equal(device.reads.at(-1), BOOT + 15);
        }
    });

    test(`third-party ${profile.date} permits backed-up SDCR Recovery only, never a selector patch`, stock, async () => {
        const boot = thirdParty(path);
        for (const includeSPL of [false, true]) {
            let saved;
            const selector = includeSPL ? new Uint8Array(204) : undefined;
            const {device, kit, session} = recoverySetup(parts => {saved = parts;}, selector, path);
            kit.splProfiles = SPL_PROFILES;
            device.blocks.set(BOOT, boot);
            if (includeSPL) {
                await assert.rejects(session.run(), /Unknown SPL/);
                assert.deepEqual(device.writes, []);
                assert.equal(saved, undefined);
            } else {
                await session.run();
                assert.deepEqual(Object.keys(saved).sort(), ['recovery', 'recoveryKernel']);
                assert.deepEqual(device.writes, [65, 0]);
            }
        }
    });

    test(`third-party ${profile.date} cannot authorize SPL, OTA, Userdata or MAC writes`, stock, async () => {
        const boot = thirdParty(path);
        const target = new Uint8Array(readFileSync(path));
        for (const key of ['spl', 'ota', 'userdata', 'mac']) {
            const {device, kit, session} = setup(['recovery', 'recoveryKernel', key], key === 'spl' ? {spl: target} : {});
            kit.splProfiles = SPL_PROFILES;
            device.blocks.set(BOOT, boot);
            await assert.rejects(session.run(), /Unknown SPL/);
            assert.deepEqual(device.writes, []);
        }
        target.set(boot);
        assert.throws(() => validateImage('spl', target), /Unsupported/);
    });

    test(`third-party ${profile.date} rejects damaged ROM CRCs, false signatures and resealed layout changes`, stock, async () => {
        const boot = thirdParty(path);
        for (const offset of [9, 15, 0x1901, 0x100, 0x7ff, 0x3809, 0x3833, 0x3e50, profile.end, 0x5800, BLOCK - 1, 12]) {
            const {device, kit, session} = setup(['mainos', 'mainKernel']);
            const bad = boot.slice();
            bad[offset] ^= 1;
            if (offset !== 9 && offset !== 15 && offset !== 0x1901) reseal(bad);
            kit.splProfiles = SPL_PROFILES;
            device.blocks.set(BOOT, bad);
            await assert.rejects(session.run(), /Unknown SPL/);
            assert.deepEqual(device.writes, []);
        }
    });

    test(`third-party ${profile.date} must remain unchanged before erase and at final readback`, stock, async () => {
        for (const late of [false, true]) {
            const {device, kit, session} = setup(['recovery', 'recoveryKernel']);
            kit.splProfiles = SPL_PROFILES;
            device.blocks.set(BOOT, thirdParty(path));
            const change = () => {
                const first = device.blocks.get(BOOT);
                first[0x1903] ^= 1;
                reseal(first);
            };
            if (late) device.onWrite = i => {if (!i) change();};
            else device.onRead = i => {if (i === 64) change();};
            await assert.rejects(session.run(), /SPL changed/);
            assert.deepEqual(device.writes, late ? [64, 0] : []);
            assert.equal(device.action, undefined);
        }
    });

    const fixtures = {skip: !(process.env.SPL_SELECTOR && path)};
    test(`host patches ${profile.date} in place, backs it up and skips all three images on rerun`, fixtures, async () => {
        let backup;
        const {device, session, kit, originalKernel} = recoverySetup(async parts => {
            assert.deepEqual(device.writes, []);
            backup = parts;
        }, readFileSync(process.env.SPL_SELECTOR), path);
        if (profile !== DEC) device.chip = 0xe5b2;
        await session.run();
        assert.equal(hex(backup.spl.bytes), profile.stock);
        assert.equal(backup.spl.sha256, profile.stock);
        assert.deepEqual(backup.recoveryKernel.bytes, originalKernel);
        assert.deepEqual(device.writes, [65, 0, BOOT]);
        const flashed = backup.spl.bytes.slice();
        flashed.set(device.blocks.get(BOOT));
        assert.equal(hex(flashed), profile.custom);
        assert.equal(kit.request.files.spl, undefined);
        delete kit.images.spl;
        device.action = undefined;
        device.reads = [];
        const second = new Session(device, kit, () => {}, () => {}, () => assert.fail('No stock files remain'));
        assert.equal((await second.run()).writtenBlocks, 0);
        assert.deepEqual(device.writes, [65, 0, BOOT]);

        const restore = setup(['spl'], {spl: backup.spl.bytes});
        restore.kit.splProfiles = SPL_PROFILES;
        restore.device.chip = device.chip;
        restore.device.blocks.set(BOOT, device.blocks.get(BOOT));
        await restore.session.run();
        assert.deepEqual(restore.device.writes, [BOOT]);
        assert.deepEqual(restore.device.blocks.get(BOOT), backup.spl.bytes.subarray(0, BLOCK));
    });

    test(`${profile.date} corrupted patch or stock bytes cannot authorize any write`, fixtures, async () => {
        const selector = readFileSync(process.env.SPL_SELECTOR);
        const stock = readFileSync(path);
        stock[0x100] ^= 1;
        assert.throws(() => patchSpl(stock, selector), /factory/);
        selector[37] ^= 1;
        const {device, session} = recoverySetup(() => assert.fail('No backup expected'), selector, path);
        await assert.rejects(session.run(), /custom SPL/);
        assert.deepEqual(device.writes, []);
    });

    test(`${profile.date} bad independent Recovery readback forbids a custom SPL write or reboot`, fixtures, async () => {
        const {device, session} = recoverySetup(parts => assert.equal(parts.spl.sha256, profile.stock),
            readFileSync(process.env.SPL_SELECTOR), path);
        device.onRead = index => {if (index === 0 && device.writes.includes(0)) device.blocks.get(0)[7] ^= 1;};
        await assert.rejects(session.run(), /independent/);
        assert.deepEqual(device.writes, [65, 0]);
        assert.equal(device.action, undefined);
    });

    test(`${profile.date} stock and custom torn prefixes can recover to July stock`,
        {skip: fixtures.skip || !process.env.SPL_STOCK}, async () => {
            const stock = readFileSync(path);
            const custom = patchSpl(stock, readFileSync(process.env.SPL_SELECTOR)).bytes;
            const target = new Uint8Array(readFileSync(process.env.SPL_STOCK));
            for (const source of [stock, custom]) for (const cut of [0x800, 0x2000, 0x3000, 0x5800]) {
                const {device, kit, session} = setup(full, {spl: target});
                kit.splProfiles = SPL_PROFILES;
                kit.request.rescue = true;
                device.chip = 0xe5b2;
                const torn = blank.slice();
                torn.set(source.subarray(0, cut));
                device.blocks.set(BOOT, torn);
                device.blocks.set(280, kit.images.mainKernel);
                await session.run();
                assert.deepEqual(device.writes, [64, 0, 344, BOOT]);
                assert.deepEqual(device.blocks.get(BOOT), target.subarray(0, BLOCK));
            }
        });
}

test('a December derivative on E5B2 is neither compatible nor repairable',
    {skip: !(process.env.SPL_STOCK_DEC && process.env.SPL_STOCK)}, async () => {
        const target = new Uint8Array(readFileSync(process.env.SPL_STOCK));
        for (const includeSPL of [false, true]) {
            const {device, kit, session} = setup(includeSPL ? full : full.slice(0, 4), includeSPL ? {spl: target} : {});
            kit.request.rescue = true;
            kit.splProfiles = SPL_PROFILES;
            device.chip = 0xe5b2;
            device.blocks.set(BOOT, thirdParty(process.env.SPL_STOCK_DEC));
            await assert.rejects(session.run(), /Unknown SPL/);
            assert.deepEqual(device.writes, []);
        }
    });

test('kernel coverage gates selected pairs before even a repair-first boot erase', async () => {
    for (const excluded of ['mainos', 'recovery']) {
        const {device, kit, session} = setup(full);
        device.chip = 0xe5b2;
        device.blocks.set(BOOT, dec.stock.subarray(0, BLOCK));
        kit.request.rescue = true;
        kit.request.nandIds = {recovery: [device.chip], mainos: [device.chip], [excluded]: [0xc892]};
        await assert.rejects(session.run(), new RegExp(`not supported by the selected ${excluded} kernel`));
        assert.deepEqual(device.writes, []);
    }
    const {device, kit, session} = setup(['recovery', 'recoveryKernel']);
    kit.request.rescue = true;
    kit.request.nandIds = {recovery: [device.chip], mainos: [0xe5b2]};
    await session.run();
    assert.deepEqual(device.writes, [64, 0]);
});

test('SDCR Recovery-only coverage is independent of the installed SPL', async () => {
    const {device, kit, session} = recoverySetup(() => assert.fail('Unexpected backup'));
    kit.request.nandIds = {recovery: [0xe5b2]};
    await assert.rejects(session.run(), /not supported by the selected recovery kernel/);
    assert.deepEqual(device.writes, []);
});

test('a replacement hash cannot authorize unverified SPL bytes or advance other writers', async () => {
    const {device, kit, session} = setup(full);
    kit.images.spl = kit.images.spl.slice();
    kit.images.spl[0x1900] ^= 1;
    await assert.rejects(session.run(), /Unverified replacement SPL/);
    assert.deepEqual(device.writes, []);
});

test('changing a verified boot image after identification invalidates the erase approval', async () => {
    const {device, kit, session} = setup(['spl']);
    kit.images.spl = kit.images.spl.slice();
    device.onRead = i => {
        if (i === BOOT && device.reads.length > 16) kit.images.spl[0x1900] ^= 1;
    };
    await assert.rejects(session.run(), /Image changed/);
    assert.deepEqual(device.writes, []);
    assert.equal(device.action, undefined);
});

test('factory keep-SPL cannot rescue a torn prefix, even with a matching stock kernel', async () => {
    const {device, kit, session} = setup(['recovery', 'recoveryKernel']);
    kit.request.rescue = true;
    device.blocks.set(BOOT, blank);
    device.blocks.set(0, kit.images.recoveryKernel);
    await assert.rejects(session.run(), /Interrupted SPL/);
    assert.deepEqual(device.writes, []);
});

for (const includeMainOS of [false, true]) test(`SDCR scoped factory rescue: MainOS=${includeMainOS}`, async () => {
    const {device, kit, session, reports} = setup(includeMainOS ? full : ['recovery', 'recoveryKernel', 'spl'], {mainKernel: kernel(5)});
    kit.request.rescue = true;
    device.setFlag(2);
    device.blocks.set(263, image(9));
    device.blocks.set(1367, image(10));
    const result = await session.run();
    assert.deepEqual(device.writes, includeMainOS ? [64, 0, 344, 280, BOOT] : [64, 0, BOOT]);
    assert.equal(result.writtenBlocks, device.writes.length);
    assert.equal(device.action, REBOOT_RESCUE);
    assert.deepEqual(device.blocks.get(263), image(9));
    assert.deepEqual(device.blocks.get(1367), image(10));
    assert.equal(device.reads.filter(i => i === 344).length, includeMainOS ? 2 : 0);
    assert.match(reports.at(-1), /pending/);
    await assert.rejects(session.run(), /already used/);
});

test('all eight partitions, disjoint writers, retained markers and selector transition before SPL', async () => {
    const {device, kit, session} = setup(Object.keys(bounds));
    device.bad = new Set([0, 64, 280, 344, 1384, 1388, 2046]);
    device.blocks.set(2047, image(42)); // obsolete UBI data beyond this shorter image
    const result = await session.run();
    assert.deepEqual(device.writes.slice(0, 2), [65, 1]);
    assert.deepEqual(device.writes.slice(-5), [345, 281, 1376, 1368, 264]);
    assert.ok(device.writes.includes(1385) && device.writes.includes(2047));
    assert.ok(device.writes.indexOf(1385) > device.writes.indexOf(2047));
    assert.equal(device.flag, 3);
    assert.equal(result.verified, true);
    assert.equal(device.action, REBOOT_RESCUE);
    assert.deepEqual(device.blocks.get(BOOT), kit.images.spl.slice(0, BLOCK));
    assert.deepEqual(device.blocks.get(1376), kit.images.mac.slice(0, BLOCK));
});

for (const key of Object.keys(bounds)) test(`isolated ${key} cannot change another partition`, async () => {
    const {device, kit, session} = setup([key]);
    kit.request.afterFlash = null;
    const [start, end] = bounds[key];
    if (key === 'mainos' || key === 'ota') device.blocks.set(280, kernel(3));
    if (key === 'recovery') device.blocks.set(0, kernel(3));
    if (key.endsWith('Kernel') || key === 'ota') {
        const recovery = key === 'recoveryKernel';
        const padded = blank.slice();
        padded.set(filesystem(recovery));
        device.blocks.set(recovery ? 64 : 344, padded);
    }
    const result = await session.run();
    assert.ok(device.writes.includes(start));
    assert.ok(device.writes.every(i => i >= start && i < end));
    assert.equal(result.rebootRequested, false);
    assert.equal(result.afterFlash, null);
    assert.equal(device.action, undefined);
});

test('erased selector is repaired and verified before other writers can run', async () => {
    const {device, session} = setup([...full, 'ota']);
    device.setFlag(4);
    await session.run();
    assert.deepEqual(device.writes, [1368, 64, 0, 344, 280, 264]);
    assert.equal(device.flag, 3);
});

test('a recognized custom SPL can replace stock, never its tail', async () => {
    const {device, session, kit, stock, custom} = setup(['spl']);
    device.blocks.set(BOOT, stock.slice(0, BLOCK));
    kit.images.spl = custom;
    kit.request.files.spl.sha256 = jul.profile.custom;
    await session.run();
    assert.deepEqual(device.writes, [BOOT]);
    assert.deepEqual(device.blocks.get(BOOT), custom.slice(0, BLOCK));
});

for (const version of models) for (const [kind, current] of [['stock', version.stock], ['custom', version.custom]]) {
    test(`MainOS alone keeps ${version.profile.date} ${kind} untouched`, async () => {
        const {device, session} = setup(['mainos']);
        if (version !== dec) device.chip = 0xe5b2;
        device.blocks.set(BOOT, current.subarray(0, BLOCK));
        device.blocks.set(280, kernel(3));
        await session.run();
        assert.deepEqual(device.writes, [344]);
    });
}

// Versions are listed in independently known release order. Exercise all
// four stock/custom combinations, including exact no-ops and unpatches.
async function transitions(versions) {
    const profiles = versions.map(v => v.profile);
    for (const [i, source] of versions.entries()) for (const [j, target] of versions.entries()) {
        for (const from of ['stock', 'custom']) for (const to of ['stock', 'custom']) {
            const label = `${source.profile.date} ${from} to ${target.profile.date} ${to}`;
            const {device, session, kit} = setup(i > j ? [...full, 'ota'] : full, {spl: target[to]});
            kit.splProfiles = profiles;
            if (i && j) device.chip = 0xe5b2;
            device.blocks.set(BOOT, source[from].subarray(0, BLOCK));
            if (i > j) {
                device.setFlag(4); // even an urgent OTA repair must not start
                await assert.rejects(session.run(), /downgrade/, label);
                assert.deepEqual(device.writes, [], label);
            } else {
                await session.run();
                const expected = [64, 0, 344, 280];
                if (i !== j || from !== to) expected.push(BOOT);
                assert.deepEqual(device.writes, expected, label);
                assert.deepEqual(device.blocks.get(BOOT), target[to].subarray(0, BLOCK), label);
            }
        }
    }
}

test('SPL transitions allow same versions and upgrades last, never downgrades', () => transitions(models));

test('captured SPLs and their selectors obey the complete stock/custom transition matrix',
    {skip: !process.env.SPL_SELECTOR || captures.some(([, path]) => !path)}, async () => {
        const selector = readFileSync(process.env.SPL_SELECTOR);
        const versions = captures.map(([profile, path]) => {
            const stock = new Uint8Array(readFileSync(path));
            const custom = patchSpl(stock, selector).bytes;
            assert.equal(hex(stock), profile.stock);
            assert.equal(hex(custom), profile.custom);
            return {profile, stock, custom};
        });
        await transitions(versions);
    });

test('E5B2 with December requires July stock first, independently verified before other writes', async () => {
    for (const spl of [undefined, dec.stock, dec.custom, mar.stock, mar.custom, jul.custom]) {
        const {device, session} = spl ? setup(full, {spl}) : setup(['mainos', 'mainKernel']);
        device.chip = 0xe5b2;
        device.blocks.set(BOOT, dec.stock.subarray(0, BLOCK));
        await assert.rejects(session.run(), /E5B2.*July factory SPL/);
        assert.deepEqual(device.writes, []);
    }
    for (const corrupt of [false, true]) {
        const {device, session, kit} = setup(full);
        kit.request.rescue = true;
        device.chip = 0xe5b2;
        device.blocks.set(BOOT, dec.custom.subarray(0, BLOCK));
        if (corrupt) {
            device.onRead = i => {if (i === BOOT && device.writes.length) device.blocks.get(BOOT)[1] ^= 1;};
            await assert.rejects(session.run(), /Independent SPL readback/);
            assert.deepEqual(device.writes, [BOOT]);
        } else {
            await session.run();
            assert.deepEqual(device.writes, [BOOT, 64, 0, 344, 280]);
        }
    }
});

test('sparse batches compact independently, corrected reads agree, partial tail padded, headers last', async () => {
    const mainos = new Uint8Array(9 * BLOCK + 3).fill(7);
    const {device, session} = setup(full, {mainos});
    device.bad = new Set([0, 1, 63, 64, 280, 344, 345, 347, 348, 349, 350, 351, 352]);
    device.corrected = 353;
    device.blocks.set(354, image(7));
    const result = await session.run();
    assert.deepEqual(device.writes, [65, 2, 361, 360, 359, 358, 357, 356, 355, 353, 346, 281, BOOT]);
    assert.equal(device.reads.filter(i => i === 353).length, 4);
    assert.deepEqual(device.blocks.get(361), blank.slice().fill(7, 0, 3));
    assert.ok(result.correctedReads >= 2);
});

test('late markers across MainOS include the four measured bad blocks, and no partition borrows space', () => {
    const map = new Uint8Array(136);
    for (const i of [220, 470, 720, 970]) map[8 + (i >> 3)] |= 1 << (i % 8);
    const good = positions('mainos', map, 1020 * BLOCK);
    assert.equal(good[220], 344 + 221);
    assert.equal(good.at(-1), 1367);
    assert.throws(() => positions('mainos', map, 1021 * BLOCK), /Not enough/);
    assert.throws(() => positions('mainKernel', map, 65 * BLOCK), /Not enough/);
});

test('last usable block in all four boot streams', async () => {
    const {device, session} = setup(full);
    for (let i = 0; i < 1368; ++i) if ((i < BOOT || i >= 280) && ![63, 263, 343, 1367].includes(i)) device.bad.add(i);
    await session.run();
    assert.deepEqual(device.writes, [263, 63, 1367, 343, BOOT]);
});

test('already matching images are read twice and never rewritten', async () => {
    const {device, kit, session} = setup(full);
    for (const key of full) device.blocks.set(bounds[key][0], kit.images[key].slice(0, BLOCK));
    assert.equal((await session.run()).writtenBlocks, 0);
    assert.equal(device.reads.filter(i => i === 344).length, 2);
    assert.deepEqual(device.writes, []);
    assert.equal(device.action, REBOOT_RESCUE);
});

for (const [label, fault, message] of [
    ['E5B2 with incompatible SPL and erased selector', d => {
        d.chip = 0xe5b2; d.setFlag(4); d.blocks.set(BOOT, dec.stock.subarray(0, BLOCK));
    }, /valid boot selector/],
    ['unknown NAND', d => d.chip = 0x1234, /not supported/],
    ['pending Recovery', d => d.setFlag(2), /pending/],
    ['erased selector', d => d.setFlag(4), /explicit OTA/],
    ['alternate layout', d => d.blocks.get(BOOT)[0x5800] ^= 1, /Unknown/],
    ['non-empty boot tail', d => d.blocks.set(279, image(0)), /after the SPL/],
    ['torn SPL, no kernel', (d, k) => {d.blocks.set(BOOT, blank); k.request.rescue = true;}, /without a matching/],
    ['changed selector', d => d.onRead = i => {if (i === 64) d.setFlag(3);}, /selection changed/],
    ['unavailable filesystem', d => {for (let i = 344; i < 1368; ++i) d.bad.add(i);}, /Not enough good.*MainOS/],
    ['unavailable kernel', d => {for (let i = 0; i < 64; ++i) d.bad.add(i);}, /Not enough good.*Recovery/],
    ['marker drift', d => d.onScan = i => {if (!i && d.scans.length > 1) d.bad.add(7);}, /map changed/],
    ['identity ECC', d => d.corrected = BOOT, /identity/],
    ['late uncorrectable', d => d.onRead = i => { if (i === 280) throw new Error('Uncorrectable NAND ECC'); }, /Uncorrectable/],
    ['unstable data', d => {d.corrected = 64; d.onRead = i => {
        if (i === 64 && d.reads.filter(x => x === i).length > 1) d.blocks.set(i, image(8));
    };}, /Unstable/],
]) test(`${label} stops before the first erase anywhere`, async () => {
    const {device, kit, session} = setup(full);
    fault(device, kit);
    await assert.rejects(session.run(), message);
    assert.equal(session.mayHaveWritten, false);
    assert.equal(device.action, undefined);
    assert.deepEqual(device.writes, []);
});

for (const [key, inject, reason] of [
    ['ota', d => d.bad.add(1368), /fixed/], ['ota', d => d.blocks.set(1374, image(2)), /nonempty OTA/],
    ['mac', d => d.bad.add(1382), /fixed/], ['mac', d => d.blocks.set(1376, image(1)), /authorized/],
    ['userdata', d => {for (let i = 1384; i < 2040; ++i) d.bad.add(i);}, /reserves/],
]) test(`${key} ${reason} preflight failure stops the entire multi-target plan`, async () => {
    const {device, kit, session} = setup([...full, key]);
    kit.request.afterFlash = 'poweroff';
    inject(device);
    await assert.rejects(session.run(), reason);
    assert.equal(device.action, undefined);
    assert.deepEqual(device.writes, []);
});

test('only a whole stock kernel can anchor an erased SPL', async () => {
    for (const corrupt of [false, true]) {
        const recoveryKernel = kernel(6, 2);
        const {device, kit, session} = setup(full, {recoveryKernel});
        kit.request.rescue = true;
        device.blocks.set(BOOT, blank);
        device.bad.add(0);
        device.blocks.set(1, recoveryKernel.slice(0, BLOCK));
        device.blocks.set(2, recoveryKernel.slice(BLOCK));
        if (corrupt) {
            device.blocks.get(2)[BLOCK - 1] ^= 1;
            await assert.rejects(session.run(), /without a matching stock kernel/);
            assert.deepEqual(device.writes, []);
        } else {
            await session.run();
            assert.deepEqual(device.writes, [64, 344, 280, BOOT]);
        }
    }
});

test('exact interrupted and unknown identities give distinct live diagnostics before any erase', async () => {
    for (const spl of [dec.stock, dec.custom, mar.stock, mar.custom, jul.custom, jul.stock]) {
        const {device, session, kit} = setup(full, {spl});
        kit.request.rescue = spl === jul.stock;
        const live = new Uint8Array(16 * BLOCK).fill(255);
        if (spl === jul.stock) live[0] = 1; // not a known prefix, even with an intact kernel
        device.blocks.set(BOOT, live.subarray(0, BLOCK));
        device.blocks.set(0, kit.images.recoveryKernel);
        const kind = spl === jul.stock ? 'Unknown' : 'Interrupted';
        await assert.rejects(session.run(), new RegExp(`${kind} SPL.*NAND c892.*${hex(live)}`));
        assert.deepEqual(device.writes, []);
    }
});

test('a dependency pin never authorizes a write to the required slot', async () => {
    const {device, kit, session} = setup(['mainos', 'mainKernel']);
    kit.request.pins.recovery = {size: BLOCK, sha256: hex(image(2))};
    await assert.rejects(session.run(), /NAND SHA-256/);
    assert.deepEqual(device.writes, []);
});

for (const [label, inject, reason] of [
    ['lost acknowledgement', d => d.onWrite = () => {throw new Error('USB gone');}, /USB gone/],
    ['bad USB readback', d => d.onWrite = () => {d.batch[34] ^= 1;}, /USB verification/],
    ['map change after erase', d => d.onWrite = () => d.bad.add(9), /map changed/],
    ['final independent read', d => d.onRead = i => {if (i === 344 && d.writes.includes(i)) d.blocks.set(i, image(2));}, /independent/],
    ['late SPL drift', d => d.onRead = i => {if (i === BOOT && d.writes.length) d.blocks.get(BOOT)[5] ^= 1;}, /SPL changed/],
]) test(`${label} cannot advance to SPL, final action or replay`, async () => {
    const {device, kit, session} = setup(full);
    kit.request.afterFlash = 'maskrom';
    inject(device);
    await assert.rejects(session.run(), reason);
    assert.equal(session.mayHaveWritten, true);
    assert.equal(session.verified, false);
    await assert.rejects(session.run(), /already used/);
    assert.ok(!device.writes.includes(BOOT));
    assert.equal(device.writes.filter(i => i === 64).length, 1);
    assert.equal(device.action, undefined);
});

for (const [afterFlash, command] of [['reboot', REBOOT_RESCUE], ['maskrom', MASK_ROM_RESCUE], ['poweroff', POWER_OFF_RESCUE]]) {
    test(`${afterFlash} follows the last SPL readback and preserves the boot selector`, async () => {
        const {device, session, kit} = setup(['spl']);
        device.setFlag(3);
        kit.request.afterFlash = afterFlash;
        device.onAction = () => {
            assert.equal(session.verified, true);
            assert.equal(device.reads.at(-1), BOOT + 15);
        };
        const result = await session.run();
        assert.equal(result.afterFlash, afterFlash);
        assert.equal(result.rebootRequested, afterFlash === 'reboot');
        assert.equal(device.action, command);
        assert.deepEqual(device.writes, [BOOT]);
        assert.equal(device.flag, 3);
    });

    test(`failed ${afterFlash} cannot turn verified data into an uncertain write or trigger a fallback`, async () => {
        const {device, session, kit} = setup(['spl']);
        kit.request.afterFlash = afterFlash;
        device.onAction = () => {throw new Error('lost acknowledgement');};
        await assert.rejects(session.run(), /acknowledgement/);
        assert.equal(session.verified, true);
        assert.equal(device.action, command);
        await assert.rejects(session.run(), /already used/);
    });
}
