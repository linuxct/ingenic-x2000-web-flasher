// SPDX-License-Identifier: AGPL-3.0-or-later
import {build} from 'esbuild';
import {readFile, mkdir, copyFile, writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {DDR, JUL, SELECTOR_SIZE, SELECTOR_SHA256, SLOTS, FACTORY_KEYS} from './src/disc.mjs';
import {kernelCoverage} from './src/plan.mjs';

// Distributor builds contain only the authorized writers. Neither the page
// nor a firmware server can supply a writer or change the embedded policy.
const args = process.argv.slice(2);
const recovery = args[0] === '--recovery';
const pair = ['recovery', 'recoveryKernel'];
function identity(row, keys, extra = []) {
    if (Object.keys(row).some(key => !keys.includes(key) && !extra.includes(key)))
        throw new Error('Unexpected profile target');
    const profile = {};
    for (const key of keys) {
        const {sha256, size} = row[key];
        if (Object.hasOwn(row[key], 'nandIds') || !Number.isSafeInteger(size) || size <= 0 ||
            typeof sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(sha256) ||
            (key === 'spl' ? sha256 !== JUL.stock || size !== 2 << 20 : size > SLOTS[key].limit))
            throw new Error(`Invalid ${key} identity`);
        profile[key] = {sha256, size};
    }
    return profile;
}

const profiles = [];
let selector;
if (args.length) {
    if (args.length !== 2 || (!recovery && args[0] !== '--factory'))
        throw new Error('Usage: node build.mjs [--factory|--recovery verified-profiles.json]');
    const rows = JSON.parse(await readFile(args[1], 'utf8'));
    if (!Array.isArray(rows) || !rows.length) throw new Error('Missing verified profiles');
    for (const row of rows) {
        const profile = recovery ? identity(row, pair, ['stock', 'selector', 'nandIds']) :
            identity(row, FACTORY_KEYS, ['nandIds']);
        if (Object.hasOwn(row, 'nandIds')) profile.nandIds = kernelCoverage(row, recovery);
        if (recovery) {
            profile.stock = identity(row.stock, pair);
            const patch = Buffer.from(row.selector, 'base64');
            if (patch.length !== SELECTOR_SIZE || createHash('sha256').update(patch).digest('hex') !== SELECTOR_SHA256)
                throw new Error('Unknown DISC selector patch');
            selector = patch.toString('base64');
        }
        profiles.push(profile);
    }
}
const drivers = {};
const writers = recovery ? [...pair, 'customSpl'] : profiles.length ?
    [...FACTORY_KEYS.filter(key => key !== 'spl'), 'stockSpl'] : [...Object.keys(SLOTS), 'stockSpl', 'customSpl'];
const names = ['ddr', 'reader', ...writers];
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
    define: {DISC_BUILD: JSON.stringify({drivers, profiles, recovery, selector})},
    banner: {js: '/*! AGPL-3.0-or-later | https://github.com/linuxct/ingenic-x2000-web-flasher | see accompanying licenses */'},
    outfile: 'dist/index.mjs'});
const sha = createHash('sha256').update(await readFile('dist/index.mjs')).digest('hex');
await writeFile('dist/SHA256SUMS', `${sha}  index.mjs\n`);
console.log(`Built ${recovery ? 'Recovery installer' : profiles.length ? 'stock rescue' : 'custom firmware'} module: ${sha}`);
