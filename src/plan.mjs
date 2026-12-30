// SPDX-License-Identifier: AGPL-3.0-or-later
import {BLOCK, SLOTS, JUL, SPL_PROFILES, splProfile, DDR, FACTORY_KEYS, NAND_IDS} from './disc.mjs';
import {digest, validateImage} from './image.mjs';
import {validateUbi} from './ubi.mjs';

const CHUNK = 8 << 20;
const INSTALL = ['recovery', 'recoveryKernel', 'userdata', 'mainos', 'mainKernel', 'mac', 'ota', 'spl'];
const sha = h => typeof h === 'string' && /^[a-f0-9]{64}$/.test(h);

// Snapshot the entire request synchronously. An input widget or progress
// callback mutating the caller's object must not change an approved target.
export function fields(value, allowed, label) {
    if (!value || Object.getPrototypeOf(value) !== Object.prototype) throw new TypeError(`Invalid ${label}`);
    for (const key of Reflect.ownKeys(value)) {
        const descriptor = Object.getOwnPropertyDescriptor(value, key);
        if (!allowed.includes(key) || !descriptor.enumerable || !('value' in descriptor))
            throw new TypeError(`Unexpected ${label} field: ${String(key)}`);
    }
}

function descriptor(key, item, readOnly) {
    const chunked = !readOnly && Object.hasOwn(item, 'chunks');
    const local = !readOnly && Object.hasOwn(item, 'file');
    const allowed = readOnly ? [] : key === 'mac' ? ['file', 'currentSha256'] :
        local ? ['file'] : chunked ? ['chunks', 'base'] : ['url'];
    fields(item, ['sha256', 'size', ...allowed], key);
    const {size, sha256} = item;
    if (!sha(sha256) || !Number.isSafeInteger(size) || (key === 'spl' ?
        size !== 2 << 20 || !splProfile(sha256) :
        size < (key.endsWith('Kernel') ? BLOCK : 96) || size > SLOTS[key].limit ||
        (SLOTS[key].fixed && size !== SLOTS[key].limit) || (key === 'userdata' && size % BLOCK !== 0)))
        throw new Error(`Invalid ${key} size or SHA-256`);
    if (readOnly) return {size, sha256};
    if (key === 'mac' && (!local || !sha(item.currentSha256)))
        throw new Error('MAC restore requires a local device backup and the existing partition SHA-256');
    if (local) {
        if (!(item.file instanceof File) || item.file.size !== size) throw new Error(`Wrong ${key} file size`);
        return {size, sha256, file: item.file, currentSha256: item.currentSha256};
    }
    const path = chunked ? item.base : item.url;
    if (typeof path !== 'string' && !(path instanceof URL)) throw new TypeError(`Missing ${key} URL`);
    const url = new URL(path, location.href);
    if (url.origin !== location.origin || !/^https?:$/.test(url.protocol) || url.username || url.password || url.hash)
        throw new Error('Use same-origin firmware URLs without credentials or fragments');
    if (!chunked) return {size, sha256, url: url.href};
    if (!url.pathname.endsWith('/') || url.search || !Array.isArray(item.chunks) || item.chunks.length !== Math.ceil(size / CHUNK))
        throw new Error(`Invalid ${key} chunk directory or count`);
    const chunks = Array.from({length: item.chunks.length}, (_, i) => item.chunks[i]);
    if (!chunks.every(sha)) throw new Error(`Invalid ${key} chunk digest`);
    return {size, sha256, chunks, base: url.href};
}

function finalAction(options) {
    if (Object.hasOwn(options, 'reboot')) {
        if (Object.hasOwn(options, 'afterFlash')) throw new TypeError('Choose either reboot or afterFlash, not both');
        if (typeof options.reboot !== 'boolean') throw new TypeError('reboot must be a boolean');
        return options.reboot ? 'reboot' : null;
    }
    if (!Object.hasOwn(options, 'afterFlash')) return 'reboot';
    const {afterFlash} = options;
    if (!['reboot', 'poweroff', 'maskrom'].includes(afterFlash))
        throw new TypeError('afterFlash must be reboot, poweroff or maskrom');
    return afterFlash;
}

// Only a distributor's embedded, identity-matched profile can narrow the
// reviewed USB list. Legacy profiles have no per-kernel metadata.
export function kernelCoverage(profile, recoveryOnly) {
    if (!Object.hasOwn(profile, 'nandIds')) return;
    const {nandIds} = profile;
    const keys = recoveryOnly ? ['recovery'] : ['recovery', 'mainos'];
    fields(nandIds, keys, 'nandIds');
    for (const key of keys) {
        const ids = nandIds[key];
        if (!Object.hasOwn(nandIds, key) || !Array.isArray(ids) || !ids.length || ids.length > NAND_IDS.length ||
            new Set(ids).size !== ids.length) throw new Error(`Invalid ${key} nandIds`);
        for (const id of ids) if (!NAND_IDS.includes(id)) throw new Error(`Invalid ${key} nandIds`);
    }
    return nandIds;
}

export function plan(options, profiles) {
    const rescue = profiles !== undefined;
    const scope = rescue ? ['includeMainOS', 'includeSPL'] : ['requires'];
    fields(options, ['images', ...scope, 'reboot', 'afterFlash'], 'plan');
    const {images, requires = {}, includeMainOS} = options;
    const afterFlash = finalAction(options);
    fields(images, rescue ? FACTORY_KEYS : INSTALL, 'image');
    fields(requires, ['mainos', 'mainKernel', 'recovery', 'recoveryKernel'], 'prerequisite');
    const files = Object.create(null), pins = Object.create(null);
    for (const [key, file] of Object.entries(images)) files[key] = descriptor(key, file, false);
    for (const [key, pin] of Object.entries(requires)) {
        if (files[key]) throw new Error(`${key} cannot be both required and overwritten`);
        pins[key] = descriptor(key, pin, true);
    }
    let nandIds;
    if (rescue) {
        const includeSPL = Object.hasOwn(options, 'includeSPL') ? options.includeSPL : true;
        if (typeof includeSPL !== 'boolean') throw new TypeError('includeSPL must be a boolean');
        const profile = profiles.find(row => FACTORY_KEYS.every(key =>
            files[key]?.sha256 === row[key].sha256 && files[key].size === row[key].size));
        if (files.spl?.sha256 !== JUL.stock || typeof includeMainOS !== 'boolean' || !profile)
            throw new Error('Missing or mixed stock rescue profile');
        nandIds = kernelCoverage(profile, false);
        if (!includeSPL) delete files.spl;
        if (!includeMainOS) {
            delete files.mainos;
            // Only a torn SPL rescue needs the unselected MainOS kernel as evidence.
            if (!includeSPL) delete files.mainKernel;
        }
    }
    const targets = INSTALL.filter(k => files[k] && !(rescue && !includeMainOS && k === 'mainKernel'));
    if (!targets.length) throw new Error('Select at least one partition');
    return {files, pins, targets: Object.freeze(targets), afterFlash, rescue, nandIds,
        downloadBytes: Object.values(files).reduce((sum, f) => sum + (f.file ? 0 : f.size), 0)};
}

// The entire pair must match one published release. The optional SPL is
// derived from the verified device read, never accepted as a download here.
export function recoveryPlan(options, profiles, selector) {
    fields(options, ['images', 'includeSPL', 'reboot', 'afterFlash'], 'Recovery plan');
    const {includeSPL, ...selection} = options;
    const keys = ['recovery', 'recoveryKernel'];
    fields(selection.images, keys, 'Recovery image');
    const request = plan(selection);
    const profile = profiles.find(row => keys.every(key =>
        request.files[key]?.sha256 === row[key].sha256 && request.files[key].size === row[key].size));
    if (!profile || typeof includeSPL !== 'boolean') throw new Error('Missing or mixed Recovery profile');
    request.stock = profile.stock;
    request.nandIds = kernelCoverage(profile, true);
    if (includeSPL) {
        request.selector = Uint8Array.from(atob(selector), c => c.charCodeAt(0));
        request.targets = Object.freeze([...request.targets, 'spl']);
    }
    return request;
}

// Cap bytes after content decoding. Never trust Content-Length. Fill the final
// private image buffer directly; WebUSB sees no executable until all files pass.
async function download(url, out, signal) {
    const timeout = AbortSignal.timeout(120000);
    const response = await fetch(url, {redirect: 'error', mode: 'same-origin', credentials: 'omit',
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout});
    if (response.status !== 200 || !response.body) throw new Error(`Firmware download failed (HTTP ${response.status})`);
    let used = 0;
    const reader = response.body.getReader();
    for (;;) {
        const {value, done} = await reader.read();
        if (done) break;
        if (value.length > out.length - used) {
            await reader.cancel();
            throw new Error('Oversized firmware download');
        }
        out.set(value, used);
        used += value.length;
    }
    if (used !== out.length) throw new Error('Truncated firmware download');
}

export async function prepare(request, drivers, signal, progress) {
    const programs = Object.create(null), images = Object.create(null);
    const spl = request.files.spl?.sha256;
    const splWriter = spl && splProfile(spl).stock === spl ? 'stockSpl' : 'customSpl';
    for (const key of ['ddr', 'reader', ...request.targets]) {
        const driver = drivers[key === 'spl' ? splWriter : key];
        const bytes = Uint8Array.from(atob(driver.data), c => c.charCodeAt(0));
        if (digest(bytes) !== driver.sha256 || (key === 'ddr' && driver.sha256 !== DDR))
            throw new Error(`Invalid ${key} RAM program`);
        programs[key] = bytes;
    }
    let done = 0, otaFlag, minimumPebs;
    for (const [key, file] of Object.entries(request.files)) {
        signal?.throwIfAborted();
        const bytes = file.file ? new Uint8Array(await Blob.prototype.arrayBuffer.call(file.file)) : new Uint8Array(file.size);
        if (file.chunks) {
            for (const [i, id] of file.chunks.entries()) {
                const chunk = bytes.subarray(i * CHUNK, (i + 1) * CHUNK);
                await download(`${file.base}${id}.bin`, chunk, signal);
                if (digest(chunk) !== id) throw new Error(`${key} chunk SHA-256 mismatch`);
                progress('download', 'Verifying firmware', done + i * CHUNK + chunk.length, request.downloadBytes);
            }
        } else if (!file.file) await download(file.url, bytes, signal);
        const hash = key === 'spl' ? validateImage(key, bytes) : digest(bytes);
        if (bytes.length !== file.size || hash !== file.sha256) throw new Error(`${key} SHA-256 mismatch`);
        if (key === 'userdata') minimumPebs = validateUbi(bytes);
        else if (key === 'ota') otaFlag = validateImage(key, bytes);
        else if (key !== 'spl') validateImage(key, bytes);
        images[key] = bytes;
        if (!file.file) done += bytes.length;
        progress('download', 'Verifying firmware', done, request.downloadBytes);
    }
    // Recovery derives its output pin only after reading the installed SPL.
    return {request, programs, images, splProfiles: SPL_PROFILES, otaFlag, minimumPebs};
}
