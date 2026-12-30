// SPDX-License-Identifier: AGPL-3.0-or-later
import {createFlasher, imageFromFile, isSupported, splInfo} from './index.mjs';

// A file selects its partition. No default images, raw offsets or server uploads.
const partitions = {
    mainos: ['MainOS', 'SquashFS'],
    mainKernel: ['MainOS kernel', 'uImage'],
    recovery: ['Recovery', 'SquashFS'],
    recoveryKernel: ['Recovery kernel', 'uImage'],
    ota: ['Boot selector', '1 MiB OTA record'],
    userdata: ['Userdata', 'Fresh UBI image'],
    mac: ['MAC / calibration', '1 MiB backup'],
    spl: ['SPL', '2 MiB stock or SDCR'],
};
const field = id => document.getElementById(id);
const status = field('status'), selection = field('selection'), flash = field('flash');
const current = field('current'), backup = field('backup');
const folder = field('folder'), remove = field('remove');
const progress = field('progress'), checksums = field('checksums');
const afterFlash = field('after-flash');
const requests = {reboot: 'Reboot', poweroff: 'Power off', maskrom: 'Mask ROM restart'};
const selected = new Map();
const supported = isSupported();
let backupDirectory, job;

function update() {
    job = undefined;
    flash.disabled = true;
    field('report').textContent = '';
    status.classList.remove('error');
    field('identity').hidden = !selected.has('mac');
    field('backup-options').hidden = !backup.checked;
    if (!backup.checked) backupDirectory = undefined;
    field('destination').textContent = backupDirectory?.name ?? 'None';
    remove.hidden = !backupDirectory;
    const note = field('backup-note');
    note.hidden = !backupDirectory && !folder.disabled;
    note.textContent = folder.disabled ? 'Folder backups require desktop Chrome.' :
        'A new folder will contain verified copies of the selected partitions. Keep it private.';
    const warnings = [];
    if (selected.has('spl')) {
        const spl = splInfo(selected.get('spl').image?.sha256);
        if (spl) {
            const date = `${spl.date.slice(0, 4)}-${spl.date.slice(4, 6)}-${spl.date.slice(6)}`;
            warnings.push(`Bootloader: ${spl.custom ? 'SDCR' : 'FiiO stock'} ${date}.`);
        }
        warnings.push('Interrupting a bootloader write can prevent startup.');
    }
    if (selected.has('userdata')) warnings.push('All internal userdata will be replaced.' +
        (backupDirectory ? ' A live userdata dump is not a flashable UBI image.' : ''));
    field('warnings').textContent = warnings.join('\n');

    const images = {};
    const list = checksums.querySelector('dl');
    list.replaceChildren();
    for (const [key, {image}] of selected) {
        if (!image) continue;
        images[key] = image;
        const title = document.createElement('dt'), value = document.createElement('dd');
        title.textContent = `${partitions[key][0]}: ${image.file.name}`;
        value.textContent = image.sha256;
        list.append(title, value);
    }
    checksums.hidden = !list.childElementCount;
    if (!supported) status.textContent = 'Open this page directly in Chrome with WebUSB enabled.';
    else if (!selected.size) status.textContent = 'Choose at least one image.';
    else if ([...selected.values()].some(entry => entry.error)) status.textContent = 'Replace or clear the invalid files.';
    else if (Object.keys(images).length !== selected.size) status.textContent = 'Checking local files…';
    else if (images.mac && !current.validity.valid) status.textContent = 'Enter the current 64-digit MAC / calibration SHA-256.';
    else {
        if (images.mac) images.mac = {...images.mac, currentSha256: current.value.toLowerCase()};
        try {
            job = createFlasher({images, afterFlash: afterFlash.value});
            status.textContent = `Replace: ${job.targets.map(key => partitions[key][0]).join(', ')}. ` +
                (!backup.checked ? 'No backup.' : backupDirectory ? 'Back up first.' : 'Choose a backup folder.');
            flash.disabled = false;
        } catch (error) {
            status.textContent = error.message;
            status.classList.add('error');
        }
    }
}

function fileRow(key, name, format, change) {
    const row = document.createElement('div');
    row.className = 'row';
    const label = document.createElement('label'), hint = document.createElement('small');
    label.htmlFor = key;
    hint.textContent = format;
    label.append(`${name} `, hint);
    const input = document.createElement('input');
    input.type = 'file';
    input.id = key;
    const clear = document.createElement('button');
    clear.type = 'button';
    clear.textContent = 'Clear';
    clear.setAttribute('aria-label', `Clear ${name}`);
    clear.hidden = true;
    const error = document.createElement('small');
    error.id = `${key}-error`;
    error.className = 'error';
    error.hidden = true;
    input.setAttribute('aria-describedby', error.id);
    row.append(label, input, clear, error);
    field('images').append(row);
    const refresh = () => {
        clear.hidden = !input.files.length;
        error.hidden = true;
        error.textContent = '';
        input.removeAttribute('aria-invalid');
    };
    const reset = () => { input.value = ''; refresh(); };
    input.onchange = () => { refresh(); change(); };
    clear.onclick = () => { reset(); input.focus(); change(); };
    return {row, input, error, reset};
}

for (const [key, [name, format]] of Object.entries(partitions)) {
    const source = fileRow(key, name, format, () => change(source));
    if (key === 'mac') source.row.after(field('identity'));
    const patch = key === 'spl' && fileRow('selector', 'PLAY shortcut', 'Optional SDCR patch', () => change(patch));
    if (patch) {
        const help = document.createElement('small');
        help.id = 'shortcut-help';
        help.textContent = 'Leave blank to keep the stock bootloader. Choose custom-spl-patch.bin to open SDCR by holding PLAY at power-on.';
        patch.input.setAttribute('aria-describedby', `${help.id} ${patch.error.id}`);
        patch.row.append(help);
        patch.row.hidden = true;
    }

    async function change(control) {
        const file = source.input.files[0];
        if (patch && control === source) {
            patch.reset();
            patch.row.hidden = true;
        }
        const selector = patch && patch.input.files[0];
        if (key === 'mac') current.value = '';
        const entry = {};
        if (file) selected.set(key, entry);
        else selected.delete(key);
        update();
        if (!file) return;
        try {
            entry.image = await imageFromFile(key, file, selector ? {selector} : undefined);
        } catch (err) {
            entry.error = err.message;
        }
        // A slow file must not re-select a cleared or replaced partition.
        if (selected.get(key) !== entry) return;
        if (entry.error) {
            control.error.textContent = entry.error;
            control.error.hidden = false;
            control.input.setAttribute('aria-invalid', 'true');
        } else if (patch && !selector) {
            patch.row.hidden = splInfo(entry.image.sha256).custom;
        }
        update();
    }
}

current.oninput = update;
backup.onchange = update;
afterFlash.value = 'reboot';
afterFlash.onchange = update;
folder.disabled = typeof window.showDirectoryPicker !== 'function';
folder.onclick = async () => {
    try {
        backupDirectory = await window.showDirectoryPicker({mode: 'readwrite'});
        update();
    } catch (error) {
        if (error.name !== 'AbortError') {
            status.classList.add('error');
            status.textContent = `Could not select the folder: ${error.message}\\n` +
                (backupDirectory ? `Backup folder: ${backupDirectory.name}` : 'Choose a backup folder or uncheck backups.');
        }
    }
};
remove.onclick = () => { backupDirectory = undefined; update(); folder.focus(); };

flash.onclick = async () => {
    if (flash.disabled || !job) return;
    if (backup.checked && !backupDirectory) {
        alert('Choose a backup folder or uncheck “Back up selected partitions” before flashing.');
        (folder.disabled ? backup : folder).focus();
        return;
    }
    selection.disabled = flash.disabled = true;
    const request = requests[afterFlash.value];
    status.textContent = 'Select the X2000 USB device.';
    try {
        // Call flash directly in the click handler so WebUSB can open its chooser.
        const result = await job.flash({
            backupDirectory,
            onProgress({message, current, total}) {
                progress.hidden = !total;
                if (total) progress.value = current / total;
                status.textContent = total ? `${message} · ${Math.floor(100 * current / total)}%` : message;
            },
            onReport(text) { field('report').textContent = `${text}\nAfter verification: ${request}.`; },
        });
        const verified = result.writtenBlocks ? `Verified. ${result.writtenBlocks} blocks written.` :
            'Everything matched. No blocks written.';
        status.textContent = `${verified} ${request} requested.` +
            (result.afterFlash === 'poweroff' ? ' Unplug USB now. If the Disc stays on, hold Power until the backlight turns off.' : '');
    } catch (error) {
        if (error.cancelled) {
            status.textContent = 'No device selected. Nothing written.';
        } else {
            status.classList.add('error');
            status.textContent = `${error.message}\n` + (error.verified ? `Flash verified. ${request} not confirmed.` :
                error.mayHaveWritten ? 'Flash incomplete or uncertain. Keep USB connected. Do not retry blindly.' : 'No NAND writes.');
        }
        if (!error.mayHaveWritten && !error.verified) selection.disabled = flash.disabled = false;
    } finally {
        progress.hidden = true;
    }
};
selection.disabled = false;
update();
