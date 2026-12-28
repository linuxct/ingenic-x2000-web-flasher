// SPDX-License-Identifier: AGPL-3.0-or-later
import {fields, plan, prepare, recoveryPlan} from './plan.mjs';
import {WebRom} from './usb.mjs';
import {Session} from './session.mjs';

const {drivers, profiles, recovery} = DISC_BUILD;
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
        downloadBytes: request.downloadBytes,
        // For a publisher/CI smoke test; flash always validates fresh private data.
        async verifyFiles() {
            await prepare(request, drivers, undefined, () => {});
        },
        async flash(callbacks = {}) {
            fields(callbacks, recovery ? ['onProgress', 'onReport', 'onBackup'] : ['onProgress', 'onReport'], 'callback');
            const {onProgress, onReport, onBackup} = callbacks;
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
                progress('download', 'Downloading and verifying firmware', 0, request.downloadBytes);
                const kit = await prepare(request, drivers, rom.signal, progress);
                session = new Session(rom, kit, progress, text => emit(onReport, text), onBackup);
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
    return installer(recoveryPlan(options, profiles));
}
