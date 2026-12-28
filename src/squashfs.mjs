import { decodeLzo } from './lzo.mjs';

// On-disk layout: https://dr-emann.github.io/squashfs/squashfs.html
const META = 8192;
const NONE = 0xffffffff;
const RECOVERY = 'etc/init.d/S98FIIO_recovery';
const INODE_SIZE = { 1: 32, 2: 32, 3: 24, 8: 40, 9: 56, 10: 24 };

function check(ok, message) {
  if (!ok) throw new Error(`SquashFS: ${message}`);
}

class Bytes extends DataView {
  u16(p) { return this.getUint16(p, true); }
  u32(p) { return this.getUint32(p, true); }
  u64(p, optional = false) {
    const n = this.getBigUint64(p, true);
    if (optional && n === 0xffffffffffffffffn) return -1;
    check(n <= BigInt(Number.MAX_SAFE_INTEGER), 'unsafe offset or size');
    return Number(n);
  }
  // Unix names are bytes. Do not normalize, strip BOMs or replace invalid UTF-8.
  name(p, size) {
    check(p + size <= this.byteLength, 'truncated name');
    const s = String.fromCharCode(...new Uint8Array(this.buffer, this.byteOffset + p, size));
    check(!s.includes('\0'), 'NUL in path');
    return s;
  }
}

// Inspect only the boot paths and their data, not every file in the partition.
export function validateRootfs(bytes, target) {
  check(target === 'mainos' || target === 'recovery', 'unknown rootfs target');
  check(bytes instanceof Uint8Array && bytes.length >= 96, 'short superblock');
  const sb = new Bytes(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  check(sb.u32(0) === 0x73717368 && sb.u32(28) === 4, 'expected version 4.0');
  check(sb.u16(20) === 3, 'expected LZO compression');
  const block = sb.u32(12), log = sb.u16(22), flags = sb.u16(24);
  check(log >= 12 && log <= 20 && block === 2 ** log, 'invalid block size');
  const count = sb.u32(4), fragments = sb.u32(16), ids = sb.u16(26);
  check(ids && ids <= 2 * count && fragments <= count, 'invalid table counts');
  const used = sb.u64(40), inodeStart = sb.u64(64), dirStart = sb.u64(72);
  const dataStart = flags & 0x400 ? 106 : 96;
  check(dataStart < inodeStart && inodeStart < dirStart && dirStart < used && used <= bytes.length,
    'invalid size or table order');
  if (flags & 0x400) {
    const algorithm = sb.u32(98), level = sb.u32(102);
    check(sb.u16(96) === 0x8008 && algorithm <= 4 && level <= (algorithm === 4 ? 9 : 0),
      'invalid LZO options');
  }

  // Bound expansion independently of the input size. A reference must identify
  // an actual block header, not just point somewhere inside the table.
  let blocksLeft = 1024; // 8 MiB total metadata
  function metadata(start, end) {
    const offsets = new Map();
    for (let p = start; p < end;) {
      check(blocksLeft-- > 0 && p + 2 <= end, 'oversized or truncated metadata');
      const n = sb.u16(p) & 0x7fff;
      check(n && n <= META && p + 2 + n <= end, 'invalid metadata block size');
      offsets.set(p - start, offsets.size * META);
      p += 2 + n;
    }
    const out = new Uint8Array(offsets.size * META);
    let size = 0;
    for (const [relative, offset] of offsets) {
      check(offset === size, 'short interior metadata block');
      const p = start + relative, header = sb.u16(p);
      const src = bytes.subarray(p + 2, p + 2 + (header & 0x7fff));
      if (header & 0x8000) {
        out.set(src, offset);
        size += src.length;
      } else {
        size += decodeLzo(src, out.subarray(offset, offset + META));
        check(size > offset, 'empty metadata block');
      }
    }
    const table = new Bytes(out.buffer, 0, size);
    table.position = (relative, offset) => {
      const pos = offsets.get(relative) + offset;
      check(offset < META && pos < size, 'invalid metadata reference');
      return pos;
    };
    return table;
  }

  // Walk backwards: each indexed table ends in a flat array of physical
  // pointers, and its first block bounds the preceding table.
  let boundary = used;
  function indexed(index, length, header = 0) {
    const entries = Math.ceil(length / META);
    check(index > dirStart && length > 0 && index + header + entries * 8 === boundary,
      'invalid table index');
    const start = sb.u64(index + header);
    check(start > dirStart && start < index, 'invalid table start');
    const table = metadata(start, index);
    check(table.byteLength === length, 'wrong table length');
    for (let i = 0; i < entries; i++) {
      const physical = sb.u64(index + header + i * 8);
      check(table.position(physical - start, 0) === i * META, 'invalid table pointer');
    }
    boundary = start;
    return table;
  }
  const xattrs = sb.u64(56, true);
  let attributeCount = 0;
  if (xattrs !== -1) {
    check(xattrs > dirStart && xattrs + 16 <= used, 'invalid xattr table');
    attributeCount = sb.u32(xattrs + 8);
    indexed(xattrs, attributeCount * 16, 16);
    const values = sb.u64(xattrs);
    check(values > dirStart && values < boundary, 'invalid xattr data');
    metadata(values, boundary);
    boundary = values;
  }
  indexed(sb.u64(48), ids * 4);
  const exports = sb.u64(88, true);
  check(Boolean(flags & 0x80) === (exports !== -1), 'invalid export table flag');
  const refs = exports === -1 ? null : indexed(exports, count * 8);
  const fragmentIndex = sb.u64(80, true);
  const tails = fragments ? indexed(fragmentIndex, fragments * 16) : null;
  if (!fragments) check(fragmentIndex === -1 || fragmentIndex === boundary, 'invalid fragment table');
  const dirs = metadata(dirStart, boundary);
  const ino = metadata(inodeStart, dirStart);

  function inode(ref, expectedType, expectedNumber) {
    const p = ino.position(Math.floor(ref / 65536), ref & 65535);
    check(p + 16 <= ino.byteLength, 'truncated inode');
    const type = ino.u16(p), number = ino.u32(p + 12);
    check(number && number <= count && (expectedNumber === undefined || number === expectedNumber) &&
      (!refs || refs.u64((number - 1) * 8) === ref), 'invalid inode number or reference');
    check(ino.u16(p + 4) < ids && ino.u16(p + 6) < ids, 'invalid inode owner');
    check(expectedType >= 1 && expectedType <= 3 && p + INODE_SIZE[type] <= ino.byteLength &&
      (type === expectedType || type === expectedType + 7), 'invalid boot path inode');
    const node = { p, type, mode: ino.u16(p + 2) };
    if (type === 3 || type === 10) {
      const n = ino.u32(p + 20);
      check(n && n < 4096, 'invalid symlink size');
      node.link = ino.name(p + 24, n);
    }
    if (type >= 8) {
      const pos = p + (type === 10 ? 24 + node.link.length : INODE_SIZE[type] - 4);
      check(pos + 4 <= ino.byteLength, 'truncated extended inode');
      const id = ino.u32(pos);
      check(id === NONE || id < attributeCount, 'invalid xattr index');
    }
    return node;
  }

  let entriesLeft = 65536; // aggregate scan budget, including symlink traversal
  function lookup({ p, type }, wanted) {
    const long = type === 8;
    check(long || type === 1, 'not a directory on boot path');
    const size = (long ? ino.u32(p + 20) : ino.u16(p + 24)) - 3;
    check(size >= 0, 'invalid directory size');
    if (!size) return;
    const start = dirs.position(ino.u32(p + (long ? 24 : 16)), ino.u16(p + (long ? 34 : 26)));
    const end = start + size;
    check(end <= dirs.byteLength, 'truncated directory');
    let indexes = long ? ino.u16(p + 32) : 0, index = p + 40;
    let found, previous = '';
    for (let at = start; at < end;) {
      check(at + 12 <= end, 'truncated directory header');
      const count = dirs.u32(at) + 1, base = dirs.u32(at + 4), number = dirs.u32(at + 8);
      check(count <= 256, 'invalid directory count');
      // Linux may use the extended directory index instead of scanning from
      // the start. Check its offsets and keys against the same directory run.
      let key;
      if (indexes) {
        check(index + 12 <= ino.byteLength, 'truncated directory index');
        if (ino.u32(index) === at - start) {
          const n = ino.u32(index + 8) + 1;
          check(n <= 256 && dirs.position(ino.u32(index + 4), at % META) === at,
            'invalid directory index');
          key = ino.name(index + 12, n);
          index += 12 + n;
          indexes--;
        }
      }
      at += 12;
      for (let i = 0; i < count; i++) {
        check(entriesLeft-- > 0 && at + 8 <= end, 'oversized or truncated directory');
        const n = dirs.u16(at + 6) + 1;
        check(n <= 256 && at + 8 + n <= end, 'invalid directory entry length');
        const name = dirs.name(at + 8, n);
        check(name > previous && name !== '.' && name !== '..' && !name.includes('/') &&
          (i || !key || key === name), 'invalid directory name or order');
        if (name === wanted) {
          found = inode(base * 65536 + dirs.u16(at), dirs.u16(at + 4), number + dirs.getInt16(at + 2, true));
        }
        previous = name;
        at += 8 + n;
      }
    }
    check(!indexes, 'invalid directory index offset');
    return found;
  }

  const root = inode(sb.u64(32), 1);
  function resolve(path, optional = false) {
    const stack = [root];
    const pending = path.split('/').reverse();
    let links = 0, steps = 0;
    while (pending.length) {
      check(++steps <= 512, 'boot path too complex');
      const part = pending.pop();
      if (!part || part === '.') continue;
      if (part === '..') {
        check(stack.length > 1, 'symlink escapes rootfs');
        stack.pop();
        continue;
      }
      const node = lookup(stack.at(-1), part);
      if (!node && optional && !links) return null;
      check(node, `missing /${path}`);
      if (node.link) {
        check(++links <= 40, `too many symlinks for /${path}`);
        if (node.link.startsWith('/')) stack.length = 1;
        pending.push(...node.link.split('/').reverse());
      } else if (pending.length) {
        check(node.type === 1 || node.type === 8, `not a directory in /${path}`);
        stack.push(node);
      } else return node;
    }
    return stack.at(-1);
  }

  let scratch;
  function readBlock(start, descriptor) {
    const size = descriptor & 0xffffff;
    check(descriptor < 0x2000000 && size && size <= block && start >= dataStart &&
      start + size <= inodeStart, 'invalid boot data block');
    const src = bytes.subarray(start, start + size);
    if (descriptor & 0x1000000) return src;
    scratch ??= new Uint8Array(block);
    return scratch.subarray(0, decodeLzo(src, scratch));
  }

  const checked = new Set();
  function bootFile(path, permission) {
    const { p, type, mode } = resolve(path);
    const long = type === 9;
    check((type === 2 || long) && (mode & permission), `invalid file or permissions for /${path}`);
    if (checked.has(p)) return;
    const size = long ? ino.u64(p + 24) : ino.u32(p + 28);
    check(size && size <= 8 * 1024 * 1024, `empty or oversized /${path}`);
    let start = long ? ino.u64(p + 16) : ino.u32(p + 16);
    const fragment = ino.u32(p + (long ? 44 : 20));
    const offset = ino.u32(p + (long ? 48 : 24));
    const tail = fragment === NONE ? 0 : size % block;
    let list = p + (long ? 56 : 32), nonzero = false;
    for (let left = size - tail; left > 0; left -= block) {
      check(list + 4 <= ino.byteLength, 'truncated boot block list');
      const descriptor = ino.u32(list);
      const data = readBlock(start, descriptor);
      check(data.length === Math.min(left, block), `wrong data length for /${path}`);
      nonzero ||= data.some(b => b !== 0);
      start += descriptor & 0xffffff;
      list += 4;
    }
    if (fragment !== NONE) {
      check(tail && fragment < fragments, 'invalid boot fragment');
      const pos = fragment * 16;
      const data = readBlock(tails.u64(pos), tails.u32(pos + 8));
      check(offset + tail <= data.length, `short fragment for /${path}`);
      nonzero ||= data.subarray(offset, offset + tail).some(b => b !== 0);
    }
    check(nonzero, `blank boot data for /${path}`);
    checked.add(p);
  }

  bootFile('linuxrc', 0o111);
  bootFile('sbin/init', 0o111);
  bootFile('etc/inittab', 0o444);
  if (target === 'recovery') bootFile(RECOVERY, 0o111);
  else check(!resolve(RECOVERY, true), 'Recovery image cannot be used for MainOS');
}
