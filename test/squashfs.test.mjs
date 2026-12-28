import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { chmodSync, linkSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, truncateSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import { decodeLzo } from '../src/lzo.mjs';
import { validateRootfs } from '../src/squashfs.mjs';

const marker = 'etc/init.d/S98FIIO_recovery';
const program = '#!/bin/sh\n' + '# script data\n'.repeat(800);

function image({ linuxrc = 'bin/busybox', init = '../bin/busybox', recovery = false,
  setup, options = [] } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'squashfs-'));
  try {
    const root = join(dir, 'root'), out = join(dir, 'fs');
    const path = name => join(root, name);
    for (const name of ['bin', 'sbin', 'etc/init.d']) mkdirSync(path(name), { recursive: true });
    writeFileSync(path('bin/busybox'), program, { mode: 0o755 });
    if (linuxrc) symlinkSync(linuxrc, path('linuxrc'));
    if (init) symlinkSync(init, path('sbin/init'));
    writeFileSync(path('etc/inittab'), '::sysinit:/etc/init.d/rcS\n');
    if (recovery) writeFileSync(path(marker), '#!/bin/sh\nexec /usr/bin/recovery\n', { mode: 0o755 });
    setup?.(path);
    const result = spawnSync('mksquashfs', [root, out, '-noappend', '-processors', '1',
      '-comp', 'lzo', '-b', '4096', '-all-root', '-mkfs-time', '0', '-all-time', '0', ...options]);
    if (result.error) throw result.error;
    assert.equal(result.status, 0, result.stderr.toString());
    return readFileSync(out);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const rejects = (bytes, pattern, target = 'mainos') => assert.throws(() => validateRootfs(bytes, target), pattern);

test('distinguishes MainOS from Recovery and resolves BusyBox links within a subarray', () => {
  const main = image();
  const view = Buffer.concat([Buffer.alloc(13), main]).subarray(13);
  validateRootfs(view, 'mainos');
  rejects(view, /S98FIIO_recovery/, 'recovery');
  rejects(view, /target/, 'other');
  const recovery = image({ recovery: true, linuxrc: null, init: '/bin/busybox',
    setup: path => writeFileSync(path('linuxrc'), '#!/bin/sh\nexit 0', { mode: 0o755 }) });
  validateRootfs(recovery, 'recovery');
  rejects(recovery, /Recovery/);
});

test('resolves intermediate absolute links, extended files, directory indexes and packed tails', () => {
  const main = image({ linuxrc: 'alias/./busybox', options: ['-always-use-fragments'], setup(path) {
    symlinkSync('/bin', path('alias'));
    for (let i = 0; i < 400; i++) linkSync(path('bin/busybox'), path(`bin/another-name-${i}`));
  } });
  validateRootfs(main, 'mainos');
});

test('rejects broken, cyclic, escaping and non-directory link targets', () => {
  for (const [init, error] of [['/missing', /sbin\/init/], ['../linuxrc', /symlinks/],
    ['../../bin/busybox', /escapes/], ['/bin/busybox/', /not a directory/]]) {
    rejects(image({ init, linuxrc: init === '../linuxrc' ? 'sbin/init' : 'bin/busybox' }), error);
  }
});

test('requires real executable files and readable nonempty configuration', () => {
  rejects(image({ linuxrc: 'bin' }), /linuxrc/);
  rejects(image({ setup: p => chmodSync(p('bin/busybox'), 0o644) }), /linuxrc/);
  rejects(image({ setup: p => chmodSync(p('etc/inittab'), 0o200) }), /inittab/);
  rejects(image({ setup: p => truncateSync(p('etc/inittab')) }), /inittab/);
  rejects(image({ setup: p => truncateSync(p('bin/busybox'), 8 * 1024 * 1024 + 1) }), /oversized/);
  const broken = image({ recovery: true, setup: p => chmodSync(p(marker), 0o644) });
  rejects(broken, /Recovery/);
  rejects(broken, /S98FIIO_recovery/, 'recovery');
});

test('rejects invalid superblocks and table references even with intact boot data', () => {
  const good = image();
  rejects(good.subarray(0, 95), /short superblock/);
  rejects(good.subarray(0, Number(good.readBigUInt64LE(40)) - 1), /size/);
  for (const [offset, value, error] of [[0, 0, /4\.0/], [28, 5, /4\.0/], [20, 1, /LZO/],
    [22, 44, /block size/], [12, 123, /block size/], [26, 0, /counts/]]) {
    const bad = Buffer.from(good);
    bad.writeUInt16LE(value, offset);
    rejects(bad, error);
  }
  for (const offset of [32, 40, 48, 56, 64, 72, 80, 88, Number(good.readBigUInt64LE(80))]) {
    const bad = Buffer.from(good);
    bad.writeBigUInt64LE(1n << 60n, offset);
    rejects(bad, /unsafe/);
  }
  const bad = Buffer.from(good);
  bad.writeUInt16LE(0, Number(good.readBigUInt64LE(64)));
  rejects(bad, /metadata/);
});

test('reads every compressed data block including the last and the fragment', () => {
  // In each case all data belongs to boot files. Damage the end of the last
  // compressed stream, immediately before the inode table, not a path or inode.
  for (const options of [['-no-fragments'], ['-always-use-fragments']]) {
    const bytes = image({ options, setup: p => writeFileSync(p('etc/inittab'), '::sysinit:/etc/init.d/rcS\n'.repeat(40)) });
    validateRootfs(bytes, 'mainos');
    bytes[Number(bytes.readBigUInt64LE(64)) - 1] = 255;
    rejects(bytes, /LZO/);
  }
});

test('accepts raw blocks without exports but rejects erased content', () => {
  const bytes = image({ options: ['-noI', '-noD', '-no-fragments', '-no-exports'] });
  validateRootfs(bytes, 'mainos');
  const start = bytes.indexOf(program);
  assert.ok(start >= 96);
  bytes.fill(0, start, start + program.length);
  rejects(bytes, /blank boot data/);
});

test('LZO permits overlapping matches but never invalid offsets, overruns or trailing bytes', () => {
  const data = Uint8Array.of(21, 97, 98, 99, 100, 236, 0, 17, 0, 0);
  const out = Buffer.alloc(12);
  assert.equal(decodeLzo(data, out), 12);
  assert.equal(out.toString(), 'abcdabcdabcd');
  assert.throws(() => decodeLzo(data, out.subarray(1)), /LZO/);
  for (const bad of [data.subarray(0, -1), [...data, 0], [18, 65, 236, 0, 17, 0, 0], [0, 0, 0]]) {
    assert.throws(() => decodeLzo(Uint8Array.from(bad), out), /LZO/);
  }
});
