// SPDX-License-Identifier: AGPL-3.0-or-later
import {execFileSync} from 'node:child_process';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

export function filesystem(recovery = false) {
    const dir = mkdtempSync(join(tmpdir(), 'disc-image-'));
    try {
        const root = join(dir, 'root'), out = join(dir, 'fs');
        mkdirSync(join(root, 'sbin'), {recursive: true});
        mkdirSync(join(root, 'etc/init.d'), {recursive: true});
        writeFileSync(join(root, 'linuxrc'), '#!/bin/sh\nexit 0\n', {mode: 0o755});
        symlinkSync('/linuxrc', join(root, 'sbin/init'));
        writeFileSync(join(root, 'etc/inittab'), '::sysinit:/linuxrc\n');
        if (recovery) symlinkSync('/linuxrc', join(root, 'etc/init.d/S98FIIO_recovery'));
        execFileSync('mksquashfs', [root, out, '-noappend', '-processors', '1', '-comp', 'lzo', '-all-root',
            '-mkfs-time', '0', '-all-time', '0']);
        return new Uint8Array(readFileSync(out));
    } finally { rmSync(dir, {recursive: true, force: true}); }
}
