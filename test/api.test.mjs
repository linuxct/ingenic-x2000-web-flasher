// SPDX-License-Identifier: AGPL-3.0-or-later
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {createFlasher, createStockRescue, createRecoveryInstall, imageFromFile, splInfo} from '../dist/index.mjs';
import {validateImage, crc32} from '../src/image.mjs';
import {plan, recoveryPlan} from '../src/plan.mjs';
import {DEC, MAR, JUL} from '../src/disc.mjs';
import {filesystem} from './filesystem.mjs';

const hex = data => createHash('sha256').update(data).digest('hex');
const main = filesystem();
const manifest = () => ({url: '/disc.squashfs', size: main.length, sha256: hex(main)});
const source = bytes => ({file: new File([bytes], 'image.bin'), size: bytes.length, sha256: hex(bytes)});
globalThis.location = new URL('https://firmware.example/project/');

test('local selections stay offline and are bound to the chosen partition and hash', async t => {
    t.mock.method(globalThis, 'fetch', () => assert.fail('Unexpected network request'));
    const image = await imageFromFile('mainos', new File([main], 'os.squashfs'));
    assert.equal(image.sha256, hex(main));
    const job = createFlasher({images: {mainos: image}});
    assert.deepEqual(job.targets, ['mainos']);
    await job.verifyFiles();
    await assert.rejects(imageFromFile('recovery', image.file), /S98FIIO_recovery/);
    await assert.rejects(imageFromFile('unknown', image.file), /Unknown/);
    await assert.rejects(imageFromFile('spl', new File([new Uint8Array(2 << 20)], 'spl.bin')), /Unsupported/);
    await assert.rejects(job.flash({backupDirectory: null}), /backup directory/);
    image.file = new File([new Uint8Array(main.length)], 'os.squashfs');
    await assert.rejects(createFlasher({images: {mainos: image}}).verifyFiles(), /SHA-256/);
});

test('only SPL accepts a selector and a missing patch cannot silently install stock', async () => {
    const file = new File([main], 'os.squashfs');
    await assert.rejects(imageFromFile('mainos', file, {selector: file}), /Unexpected/);
    await assert.rejects(imageFromFile('spl', file, {selector: undefined}), /selector/);
    assert.equal(splInfo(hex(main)), undefined);
});

for (const [profile, path] of [[DEC, process.env.SPL_STOCK_DEC], [MAR, process.env.SPL_STOCK_MAR], [JUL, process.env.SPL_STOCK]]) {
    test(`generic plans accept stock or custom ${profile.date} as a pinned whole SPL`, () => {
        for (const sha256 of [profile.stock, profile.custom]) {
            const spl = {url: '/boot.bin', size: 2 << 20, sha256};
            assert.deepEqual(createFlasher({images: {spl}}).targets, ['spl']);
            assert.deepEqual(splInfo(sha256), {date: profile.date, custom: sha256 === profile.custom});
            assert.throws(() => createFlasher({images: {spl: {...spl, size: 128 << 10}}}), /Invalid spl/);
        }
    });
    test(`local ${profile.date} factory and selector files produce the pinned SDCR image offline`,
        {skip: !(path && process.env.SPL_SELECTOR)}, async t => {
            t.mock.method(globalThis, 'fetch', () => assert.fail('Unexpected network request'));
            const stock = new File([readFileSync(path)], 'spl.mtd');
            const patch = readFileSync(process.env.SPL_SELECTOR);
            const selector = new File([patch], 'selector.bin');
            const original = await imageFromFile('spl', stock);
            const spl = await imageFromFile('spl', stock, {selector});
            assert.equal(original.sha256, profile.stock);
            assert.equal(spl.sha256, profile.custom);
            assert.equal(spl.file.name, `sdcr-${profile.date}.bin`);
            await createFlasher({images: {spl: original}}).verifyFiles();
            assert.equal(hex(new Uint8Array(await stock.arrayBuffer())), profile.stock);
            assert.equal((await imageFromFile('spl', spl.file)).sha256, profile.custom);
            await createFlasher({images: {spl}}).verifyFiles();
            await assert.rejects(imageFromFile('spl', spl.file, {selector}), /factory SPL/);
            patch[0]++;
            await assert.rejects(imageFromFile('spl', stock, {selector: new File([patch], 'bad.bin')}), /selector/);
        });
}

test('a logical backup restores the image extent rather than flashing the old partition tail', async () => {
    const dump = new Uint8Array(131072).fill(255);
    dump.set(main);
    const size = Number(new DataView(main.buffer).getBigUint64(40, true));
    const image = await imageFromFile('mainos', new File([dump], 'mainos.mtd'));
    assert.equal(image.sha256, hex(main.subarray(0, size)));
    await createFlasher({images: {mainos: image}}).verifyFiles();
    new DataView(dump.buffer).setBigUint64(40, BigInt(dump.length + 1), true);
    await assert.rejects(imageFromFile('mainos', new File([dump], 'mainos.mtd')), /size/);
    await assert.rejects(imageFromFile('mainos', new File([dump.subarray(1)], 'mainos.mtd')), /size/);
});

test('takes a synchronous snapshot of the full plan, uses bounded same-origin fetch', async t => {
    const images = {mainos: manifest()};
    const job = createFlasher({images});
    t.mock.method(globalThis, 'fetch', async (url, opts) => {
        assert.equal(url, 'https://firmware.example/disc.squashfs');
        assert.equal(opts.redirect, 'error');
        assert.equal(opts.mode, 'same-origin');
        assert.equal(opts.credentials, 'omit');
        return new Response(main);
    });
    images.mainos.sha256 = 'f'.repeat(64);
    images.mainos.url = 'https://wrong.example/';
    images.spl = {};
    await job.verifyFiles();
    assert.deepEqual(job.targets, ['mainos']);
    assert.throws(() => job.targets.push('spl'));
    assert.equal(job.downloadBytes, main.length);
});

for (const [label, images] of [
    ['empty', {}], ['raw NAND', {offset: 0}], ['unknown target', {mainOS: manifest()}],
    ['prototype key', JSON.parse('{"__proto__":{}}')], ['unapproved SPL', {spl: {...manifest(), size: 2 << 20}}],
    ['replace identity with download', {mac: {...manifest(), size: 1 << 20}}],
    ['oversized', {mainos: {...manifest(), size: 128 << 20}}], ['truncated OTA', {ota: manifest()}],
    ['negative', {mainos: {...manifest(), size: -1}}], ['not an integer', {recovery: {...manifest(), size: 1.5}}],
    ['bad SHA', {mainos: {...manifest(), sha256: '00'}}], ['disabling safety checks', {mainos: {...manifest(), verify: false}}],
    ['cross-origin', {mainos: {...manifest(), url: '//evil.example/image'}}],
    ['data URL', {mainos: {...manifest(), url: 'data:,test'}}],
    ['credentials', {mainos: {...manifest(), url: 'https://user@firmware.example/image'}}],
    ['getters', {get mainos() {throw new Error('getter called');}}],
]) test(`rejects ${label} before USB`, () => {
    assert.throws(() => createFlasher({images}), error => !/getter called/.test(error.message));
});

test('a normal build cannot opt into the emergency policy or disable verification', () => {
    assert.throws(() => createStockRescue({}), /no stock/);
    assert.throws(() => createRecoveryInstall({}), /no Recovery/);
    const images = {mainos: manifest()};
    assert.throws(() => createFlasher({images, reboot: 'no'}), /boolean/);
    assert.throws(() => createFlasher({images, profiles: []}), /Unexpected/);
    assert.throws(() => createFlasher({images, requires: {mainos: manifest()}}), /overwritten/);
});

test('final actions are pinned before USB and never add targets', () => {
    const images = {mainos: manifest()};
    for (const [options, action] of [[{}, 'reboot'], [{reboot: true}, 'reboot'], [{reboot: false}, null],
        [{afterFlash: 'reboot'}, 'reboot'], [{afterFlash: 'maskrom'}, 'maskrom'], [{afterFlash: 'poweroff'}, 'poweroff']]) {
        const input = {images, ...options};
        const job = createFlasher(input);
        input.afterFlash = 'other';
        assert.equal(job.afterFlash, action);
        assert.deepEqual(job.targets, ['mainos']);
    }
    for (const afterFlash of [true, false, 1, null, undefined, 'constructor', 'recovery', 'MASKROM', ['reboot']])
        assert.throws(() => createFlasher({images, afterFlash}), /afterFlash/);
    for (const reboot of [true, false])
        assert.throws(() => createFlasher({images, afterFlash: 'reboot', reboot}), /not both/);
    assert.throws(() => createFlasher({images, get afterFlash() {throw new Error('getter called');}}), /Unexpected/);
});

test('Recovery profile binds both images, forbids extra targets and requires explicit SPL consent', () => {
    const images = {recovery: manifest(), recoveryKernel: {...manifest(), size: 2 << 20}};
    const profiles = [{...structuredClone(images), stock: {}}];
    assert.deepEqual(recoveryPlan({images, includeSPL: false}, profiles).targets, ['recovery', 'recoveryKernel']);
    const patched = recoveryPlan({images, includeSPL: true, afterFlash: 'maskrom'}, profiles, btoa('patch'));
    assert.equal(patched.afterFlash, 'maskrom');
    assert.throws(() => recoveryPlan({images, includeSPL: false, afterFlash: 'none'}, profiles), /afterFlash/);
    assert.throws(() => recoveryPlan({images, includeSPL: false, afterFlash: 'poweroff', reboot: false}, profiles), /not both/);
    assert.deepEqual(patched.targets, ['recovery', 'recoveryKernel', 'spl']);
    assert.equal(patched.files.spl, undefined);
    for (const includeSPL of [undefined, 'true', 1])
        assert.throws(() => recoveryPlan({images, includeSPL}, profiles), /profile/);
    for (const extra of ['mainos', 'mainKernel', 'ota', 'spl', 'userdata', 'mac'])
        assert.throws(() => recoveryPlan({images: {...images, [extra]: manifest()}, includeSPL: true}, profiles), /Unexpected/);
    images.recovery.sha256 = 'f'.repeat(64);
    assert.throws(() => recoveryPlan({images, includeSPL: false}, profiles), /mixed/);
});

function factoryImages() {
    return {spl: {...manifest(), sha256: JUL.stock, size: 2 << 20}, recovery: manifest(),
        recoveryKernel: {...manifest(), size: 1 << 20}, mainos: manifest(), mainKernel: {...manifest(), size: 1 << 20}};
}

test('keeping SPL excludes both its writer and its download; unselected MainOS cannot supply rescue evidence', () => {
    const images = factoryImages();
    const profiles = [structuredClone(images)];
    for (const includeMainOS of [false, true]) {
        const keep = plan({images, includeMainOS, includeSPL: false}, profiles);
        const targets = includeMainOS ? ['recovery', 'recoveryKernel', 'mainos', 'mainKernel'] : ['recovery', 'recoveryKernel'];
        assert.deepEqual(keep.targets, targets);
        assert.equal(keep.downloadBytes, targets.reduce((n, k) => n + images[k].size, 0));
        assert.deepEqual(Object.keys(keep.files).sort(), targets.slice().sort());
        const replace = plan({images, includeMainOS, includeSPL: true}, profiles);
        assert.deepEqual(replace.targets, [...targets, 'spl']);
        assert.deepEqual(plan({images, includeMainOS}, profiles).targets, replace.targets);
    }
    for (const includeSPL of [null, 0, 'false', undefined])
        assert.throws(() => plan({images, includeMainOS: true, includeSPL}, profiles), /boolean/);
    images.spl.sha256 = DEC.stock;
    assert.throws(() => plan({images, includeMainOS: false, includeSPL: false}, profiles), /mixed stock/);
    assert.throws(() => createFlasher({images, includeSPL: false}), /Unexpected/);
});

test('only embedded, release-matched kernel coverage may constrain a plan', () => {
    const images = factoryImages();
    const nandIds = {recovery: [0xc892], mainos: [0xc8d2, 0xc892]};
    const pair = {recovery: images.recovery, recoveryKernel: images.recoveryKernel};
    const install = ids => recoveryPlan({images: pair, includeSPL: false}, [{...pair, stock: {}, nandIds: ids}]);
    const rescue = ids => plan({images, includeMainOS: true}, [{...images, nandIds: ids}]);
    assert.deepEqual(rescue(nandIds).nandIds, nandIds);
    assert.deepEqual(install({recovery: nandIds.recovery}).nandIds, {recovery: [0xc892]});
    for (const bad of [null, undefined, {}, [0xc892], {mainos: [0xc892]}, {...nandIds, spl: [0xc892]}]) {
        assert.throws(() => install(bad), /nandIds/);
        assert.throws(() => rescue(bad), /nandIds/);
    }
    assert.throws(() => install(nandIds), /nandIds/);
    assert.throws(() => rescue({recovery: [0xc892]}), /nandIds/);
    for (const ids of [[], 'c892', ['51346'], [0xc892, 0xc892], [0xc892, 0x1234], [1.5], Array(1)]) {
        assert.throws(() => install({recovery: ids}), /nandIds/);
        assert.throws(() => rescue({...nandIds, mainos: ids}), /nandIds/);
    }
    for (const input of [{images, nandIds}, {images: {...images, nandIds}},
        {images: {...images, recoveryKernel: {...images.recoveryKernel, nandIds}}}])
        assert.throws(() => plan({...input, includeMainOS: false}, [images]), /Unexpected/);
});

test('rejects mixed releases, never implicitly upgrades partial stock rescue to full', () => {
    const images = factoryImages();
    const profiles = [structuredClone(images)];
    const partial = plan({images, includeMainOS: false, afterFlash: 'poweroff'}, profiles);
    assert.equal(partial.afterFlash, 'poweroff');
    assert.throws(() => plan({images, includeMainOS: true, afterFlash: 'mainos'}, profiles), /afterFlash/);
    assert.throws(() => plan({images, includeMainOS: false, afterFlash: 'maskrom', reboot: true}, profiles), /not both/);
    assert.deepEqual(partial.targets, ['recovery', 'recoveryKernel', 'spl']);
    assert.equal(partial.files.mainos, undefined);
    assert.equal(partial.files.mainKernel.sha256, images.mainKernel.sha256);
    assert.throws(() => plan({images}, profiles), /stock rescue profile/);
    for (const sha256 of [DEC.stock, DEC.custom, MAR.stock, MAR.custom, JUL.custom]) {
        const other = {...images, spl: {...images.spl, sha256}};
        for (const includeSPL of [false, true])
            assert.throws(() => plan({images: other, includeMainOS: false, includeSPL}, [other]), /stock rescue profile/);
    }
    assert.throws(() => plan({images: {...images, ota: manifest()}, includeMainOS: false}, profiles), /Unexpected/);
    images.recovery.sha256 = '1'.repeat(64);
    assert.throws(() => plan({images, includeMainOS: true}, profiles), /mixed stock/);
});

for (const [label, response, error] of [
    ['short', () => new Response(main.slice(1)), /Truncated/],
    ['oversized', () => new Response(new Uint8Array(main.length + 1)), /Oversized/],
    ['modified', () => new Response(new Uint8Array(main.length)), /SHA-256/],
    ['partial', () => new Response(main, {status: 206}), /206/],
]) test(`${label} download cannot be installed`, async t => {
    t.mock.method(globalThis, 'fetch', response);
    await assert.rejects(createFlasher({images: {mainos: manifest()}}).verifyFiles(), error);
});

test('chunk hashes and assembled image digest are independently mandatory', async t => {
    const item = {base: './data/', size: main.length, sha256: hex(main), chunks: [hex(main)]};
    t.mock.method(globalThis, 'fetch', async () => new Response(main));
    const verify = () => createFlasher({images: {mainos: item}}).verifyFiles();
    await verify();
    item.sha256 = 'f'.repeat(64);
    await assert.rejects(verify(), /mainos SHA-256/);
    item.chunks[0] = item.sha256;
    await assert.rejects(verify(), /chunk SHA-256/);
});

test('cannot substitute Recovery, empty MAC or a non-canonical OTA even with the correct digest', async () => {
    const verify = images => createFlasher({images}).verifyFiles();
    await assert.rejects(verify({mainos: source(filesystem(true))}), /Recovery/);
    const empty = new Uint8Array(1 << 20).fill(255);
    await assert.rejects(verify({mac: {...source(empty), currentSha256: hex(empty)}}), /calibration/);
    empty.set(new TextEncoder().encode('ota:backup'.padEnd(256)));
    await verify({ota: source(empty)});
    empty[131072] = 4;
    await assert.rejects(verify({ota: source(empty)}), /OTA/);
});

test('even a valid header CRC cannot authorize a wrong-architecture or corrupted kernel', () => {
    const kernel = new Uint8Array(131072);
    const view = new DataView(kernel.buffer);
    const seal = () => {
        view.setUint32(4, 0);
        view.setUint32(4, crc32(kernel.subarray(0, 64)));
    };
    [0x27051956, 0, 0, kernel.length - 64, 0x80f00000, 0x80f00000, crc32(kernel.subarray(64)), 0x05050200]
        .forEach((value, i) => view.setUint32(i * 4, value));
    seal();
    kernel[500]++;
    assert.throws(() => validateImage('mainKernel', kernel), /payload CRC/);
    kernel[500]--;
    kernel[29]++;
    seal();
    assert.throws(() => validateImage('mainKernel', kernel), /header/);
});

test('the built API requires a top-level user click and serializes native choosers', async t => {
    const window = globalThis.window = Object.assign(new EventTarget(), {isSecureContext: true});
    const activation = navigator.userActivation = {isActive: true};
    let rejectChooser, calls = 0;
    navigator.usb = {requestDevice: () => {++calls; return new Promise((_, reject) => {rejectChooser = reject;});}};
    t.after(() => {delete globalThis.window; delete navigator.userActivation; delete navigator.usb;});
    const job = createFlasher({images: {mainos: manifest()}});
    await assert.rejects(job.flash(), /directly/);
    window.top = window;
    activation.isActive = false;
    await assert.rejects(job.flash(), /user click/);
    assert.equal(calls, 0);
    activation.isActive = true;
    const flash = job.flash();
    assert.equal(calls, 1);
    await assert.rejects(job.flash(), /already running/);
    rejectChooser(new DOMException('Cancelled', 'NotFoundError'));
    await assert.rejects(flash, e => e.cancelled && !e.mayHaveWritten && !e.verified);
    assert.equal(calls, 1);
});
