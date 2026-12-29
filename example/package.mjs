// SPDX-License-Identifier: AGPL-3.0-or-later
import {copyFile, lstat, mkdir, readFile, writeFile} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {SLOTS, splProfile} from '../src/disc.mjs';
import {validateImage, digest} from '../src/image.mjs';
import {validateUbi} from '../src/ubi.mjs';

// Package only the approved images, never an input directory or MAC archive.
const [out, ...args] = process.argv.slice(2);
if (!out || !args.length) throw new Error('Usage: npm run site -- NEW_FOLDER mainos=path/to/rootfs.squashfs [mainKernel=path/to/uImage ...]');
const entries = new Map();
for (const arg of args) {
    const split = arg.indexOf('=');
    const key = arg.slice(0, split), path = arg.slice(split + 1);
    if (split < 1 || entries.has(key) || key === 'mac' || (key !== 'spl' && !Object.hasOwn(SLOTS, key)))
        throw new Error(`Unknown, private or duplicate partition: ${key}`);
    const stat = await lstat(path);
    if (!stat.isFile() || !stat.size || stat.size > (key === 'spl' ? 2 << 20 : SLOTS[key].limit))
        throw new Error(`Invalid ${key} input file`);
    const bytes = await readFile(path);
    if (key === 'userdata') validateUbi(bytes);
    else validateImage(key, bytes);
    entries.set(key, bytes);
}
const root = fileURLToPath(new URL('../', import.meta.url));
await mkdir(out);
const images = {};
for (const [key, bytes] of entries) {
    const sha256 = digest(bytes);
    const file = `${sha256}.bin`;
    await writeFile(join(out, file), bytes);
    images[key] = {url: `./${file}`, size: bytes.length, sha256};
    const profile = key === 'spl' && splProfile(sha256);
    console.log(`${key}: ${profile ? `${sha256 === profile.stock ? 'Factory' : 'Custom'} SPL ${profile.date}` : sha256}`);
}
await writeFile(join(out, 'images.mjs'), `export const images = ${JSON.stringify(images, null, 2)};\n`);
for (const name of ['index.mjs', 'SHA256SUMS', 'LICENSE', 'noble-LICENSE', 'discfw-LICENSE', 'diskOS-LICENSE'])
    await copyFile(join(root, 'dist', name), join(out, name));
await copyFile(join(root, 'example/index.html'), join(out, 'index.html'));
console.log(`Publish ${out}/ on HTTPS. No USB device was accessed.`);
