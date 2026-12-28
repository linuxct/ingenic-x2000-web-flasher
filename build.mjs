// SPDX-License-Identifier: AGPL-3.0-or-later
import {build} from 'esbuild';
import {readFile, mkdir, copyFile, writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {DDR, STOCK, SLOTS, FACTORY_KEYS} from './src/disc.mjs';

// No host-supplied drivers. SDCR gets only the five programs it needs.
// A rescue distributor supplies verified OTA identities at build time, never
// via URL parameters, remote manifests or options accepted by flash().
const args = process.argv.slice(2);
const profiles = [];
if (args.length) {
    if (args.length !== 2 || args[0] !== '--factory') throw new Error('Usage: node build.mjs [--factory verified-profiles.json]');
    const rows = JSON.parse(await readFile(args[1], 'utf8'));
    if (!Array.isArray(rows) || !rows.length) throw new Error('Missing verified stock profiles');
    for (const row of rows) {
        const profile = {};
        for (const key of FACTORY_KEYS) {
            const {sha256, size} = row[key];
            if (!Number.isSafeInteger(size) || size <= 0 || !/^[a-f0-9]{64}$/.test(sha256) ||
                (key === 'spl' ? sha256 !== STOCK || size !== 2 << 20 : size > SLOTS[key].limit))
                throw new Error(`Invalid factory ${key}`);
            profile[key] = {sha256, size};
        }
        profiles.push(profile);
    }
}
const drivers = {};
const names = ['ddr', 'reader', 'stockSpl', ...(profiles.length ?
    FACTORY_KEYS.filter(key => key !== 'spl') : [...Object.keys(SLOTS), 'customSpl'])];
for (const name of names) {
    const bytes = await readFile(`device/build/${name}.bin`);
    const hash = createHash('sha256').update(bytes).digest('hex');
    if (!bytes.length || bytes.length % 4 || (name === 'ddr' ? hash !== DDR : bytes.length > 0x2800))
        throw new Error(`Invalid ${name} RAM program`);
    if (Object.values(drivers).some(d => d.sha256 === hash)) throw new Error('Indistinguishable device programs');
    drivers[name] = {sha256: hash, data: bytes.toString('base64')};
}
await mkdir('dist', {recursive: true});
for (const [source, dest] of [['LICENSE', 'LICENSE'], ['node_modules/@noble/hashes/LICENSE', 'noble-LICENSE'],
    ['device/build/diskOS-LICENSE', 'diskOS-LICENSE'], ['device/build/discfw-LICENSE', 'discfw-LICENSE']]) {
    await copyFile(source, `dist/${dest}`);
}
await build({entryPoints: ['src/index.mjs'], bundle: true, format: 'esm', platform: 'browser', target: 'chrome105',
    define: {DISC_BUILD: JSON.stringify({drivers, profiles})},
    banner: {js: '/*! AGPL-3.0-or-later | https://github.com/linuxct/ingenic-x2000-web-flasher | see accompanying licenses */'},
    outfile: 'dist/index.mjs'});
const sha = createHash('sha256').update(await readFile('dist/index.mjs')).digest('hex');
await writeFile('dist/SHA256SUMS', `${sha}  index.mjs\n`);
console.log(`Built ${profiles.length ? 'stock rescue' : 'custom firmware'} module: ${sha}`);
