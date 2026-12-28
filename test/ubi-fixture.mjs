// SPDX-License-Identifier: AGPL-3.0-or-later
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';

// Real mtd-utils output, including its LPT, masters, index and file data.
export function ubiFixture(name = 'userdata', sizing = 'vol_flags=autoresize') {
    const cwd = mkdtempSync(join(tmpdir(), 'ubi-'));
    function run(command, ...args) {
        const result = spawnSync(command, args, {cwd});
        if (result.error) throw result.error;
        assert.equal(result.status, 0, result.stderr.toString());
    }
    try {
        mkdirSync(join(cwd, 'root'));
        writeFileSync(join(cwd, 'root', 'sample'), 'test data\n'.repeat(9000));
        run('mkfs.ubifs', '-r', 'root', '-m', '2048', '-e', '126976', '-c', '620', '-F', '-x', 'none', '-U', '-o', 'fs.ubifs');
        writeFileSync(join(cwd, 'ubi.ini'), `[disc]\nmode=ubi\nimage=fs.ubifs\nvol_id=0\nvol_type=dynamic\nvol_name=${name}\n${sizing}\n`);
        run('ubinize', '-o', 'out.ubi', '-m', '2048', '-p', '128KiB', '-Q', '987654', '-e', '14', 'ubi.ini');
        return readFileSync(join(cwd, 'out.ubi'));
    } finally {
        rmSync(cwd, {recursive: true, force: true});
    }
}
