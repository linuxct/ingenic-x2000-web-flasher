// SPDX-License-Identifier: AGPL-3.0-or-later
import {fields, plan, prepare, recoveryPlan} from './plan.mjs';
import {WebRom} from './usb.mjs';
import {Session} from './session.mjs';
import {BLOCK, SLOTS, SELECTOR_SIZE, splProfile} from './disc.mjs';
import {patchSpl} from './selector.mjs';
import {digest, kernelSize, validateImage} from './image.mjs';
import {validateUbi} from './ubi.mjs';

const {drivers, profiles, recovery, selector} = DISC_BUILD;
let busy = false;
export function isSupported() {
    return typeof window !== 'undefined' && window.isSecureContext && window.top === window &&
        typeof navigator.usb?.requestDevice === 'function' && typeof AbortSignal.any === 'function';
}

function guard(event) {
    event.preventDefault();
    event.returnValue = true;
}

// A rendering error in an embedding site must not interrupt a NAND operation.
function emit(callback, value) {
    if (!callback) return;
    try {
        Promise.resolve(callback(value)).catch(console.error);
    } catch (error) {
        console.error(error);
    }
}

function installer(request) {
    return Object.freeze({
        targets: request.targets,
        afterFlash: request.afterFlash,
        downloadBytes: request.downloadBytes,
        // For a publisher/CI smoke test; flash always validates fresh private data.
        async verifyFiles() {
            await prepare(request, drivers, undefined, () => {});
        },
        async flash(callbacks = {}) {
            const allowed = ['onProgress', 'onReport'];
            if (recovery) allowed.push('onBackup');
            else if (!profiles.length) allowed.push('backupDirectory');
            fields(callbacks, allowed, 'callback');
            const {onProgress, onReport, onBackup, backupDirectory} = callbacks;
            if (backupDirectory !== undefined && (backupDirectory?.kind !== 'directory' ||
                typeof backupDirectory.getDirectoryHandle !== 'function'))
                throw new TypeError('Choose a writable backup directory');
            if (recovery && typeof onBackup !== 'function') throw new Error('A stock backup destination is required');
            if ([onProgress, onReport].some(f => f !== undefined && typeof f !== 'function'))
                throw new TypeError('Invalid event callback');
            if (busy) throw new Error('A Disc session is already running');
            if (!isSupported()) throw new Error('Open this page directly in a secure Chromium window with WebUSB');
            if (!navigator.userActivation?.isActive) throw new Error('Start flashing from a user click');
            busy = true;
            const progress = (stage, message, current, total) => emit(onProgress, {stage, message, current, total});
            let rom, session, wake;
            try {
                // No await or application callback before the native chooser.
                rom = await WebRom.open();
                window.addEventListener('beforeunload', guard);
                wake = await navigator.wakeLock?.request('screen').catch(() => null);
                progress('download', request.downloadBytes ? 'Downloading and verifying firmware' : 'Verifying local images', 0, request.downloadBytes);
                const kit = await prepare(request, drivers, rom.signal, progress);
                session = new Session(rom, kit, progress, text => emit(onReport, text), onBackup, backupDirectory);
                return await session.run();
            } catch (cause) {
                const error = new Error(cause.message, {cause});
                error.cancelled = !rom && cause.name === 'NotFoundError';
                error.mayHaveWritten = session?.mayHaveWritten ?? false;
                error.verified = session?.verified ?? false;
                throw error;
            } finally {
                window.removeEventListener('beforeunload', guard);
                await rom?.close();
                await wake?.release().catch(() => {});
                busy = false;
            }
        },
    });
}

export function splInfo(sha256) {
    const profile = splProfile(sha256);
    if (profile) return {date: profile.date, custom: sha256 === profile.custom};
}

// Pin a local selection before the flash click. prepare() rereads that File
// and checks the pin again before any NAND access. A local hash detects
// changes; it cannot tell the user who published the file.
export async function imageFromFile(key, file, options = {}) {
    if (profiles.length) throw new Error('Local images require the generic build');
    fields(options, key === 'spl' ? ['selector'] : [], 'local image');
    let patch;
    if (Object.hasOwn(options, 'selector')) {
        patch = options.selector;
        if (!(patch instanceof File) || patch.size !== SELECTOR_SIZE)
            throw new Error(`Choose the ${SELECTOR_SIZE}-byte SDCR selector file`);
    }
    if (key !== 'spl' && !Object.hasOwn(SLOTS, key)) throw new Error('Unknown DISC partition');
    const slot = SLOTS[key];
    const limit = key === 'spl' ? 2 << 20 : slot.limit;
    if (!(file instanceof File) || !file.size) throw new Error('Choose a nonempty DISC image');
    // Our logical dumps include unused good blocks. Take the payload extent
    // from its header, never from the replacement image or the dump length.
    if (file.name === `${key}.mtd` && (key.endsWith('Kernel') || key === 'mainos' || key === 'recovery')) {
        if (file.size % BLOCK || file.size > (slot.end - slot.start) * BLOCK) throw new Error('Invalid partition backup size');
        const header = new Uint8Array(await file.slice(0, 96).arrayBuffer());
        const size = key.endsWith('Kernel') ? kernelSize(header) : Number(new DataView(header.buffer).getBigUint64(40, true));
        if (size < 96 || size > file.size || size > limit) throw new Error('Invalid backed-up image size');
        file = new File([file.slice(0, size)], file.name);
    }
    if (file.size > limit) throw new Error(`Image exceeds ${limit >> 20} MiB`);
    const bytes = new Uint8Array(await Blob.prototype.arrayBuffer.call(file));
    if (patch) {
        const result = patchSpl(bytes, new Uint8Array(await Blob.prototype.arrayBuffer.call(patch)));
        const output = new File([result.bytes], `sdcr-${splProfile(result.sha256).date}.bin`);
        return {file: output, size: output.size, sha256: result.sha256};
    }
    if (key === 'spl') return {file, size: file.size, sha256: validateImage(key, bytes)};
    if (key === 'userdata') validateUbi(bytes);
    else validateImage(key, bytes);
    return {file, size: file.size, sha256: digest(bytes)};
}

export function createFlasher(options) {
    if (profiles.length) throw new Error('This distributor build permits only its verified plans');
    return installer(plan(options));
}
// Only available to a distributor that built a rescue module with verified OTA identities.
export function createStockRescue(options) {
    if (recovery || !profiles.length) throw new Error('This build has no stock SPL writer');
    return installer(plan(options, profiles));
}

export function createRecoveryInstall(options) {
    if (!recovery) throw new Error('This build has no Recovery installation profiles');
    return installer(recoveryPlan(options, profiles, selector));
}
