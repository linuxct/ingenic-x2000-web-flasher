# SPDX-License-Identifier: GPL-3.0-or-later
"""MIPS ROM entry and X2000 SFC model, based on SDCR test_spl/test_rescue.

Execute the linked RAM image including its unmodified NAND and SHA code.
Interpret the controller's command descriptors, not C function calls.
"""
from collections import namedtuple
from hashlib import sha256
from pathlib import Path
import struct

from unicorn import Uc, UC_ARCH_MIPS, UC_MODE_LITTLE_ENDIAN, UC_MODE_MIPS32
from unicorn.mips_const import UC_MIPS_REG_PC, UC_MIPS_REG_RA, UC_MIPS_REG_SP

BUILD = Path(__file__).resolve().parents[1] / 'build'
MAIL, ENTRY, STOP = 0x12401000, 0xb2401800, 0xb2404000
READBACK, INCOMING = 0x00400000, 0x00600000
READ, WRITE, SCAN, REBOOT = 0x52534352, 0x52534357, 0x5253434d, 0x52534342
MESSAGE = struct.Struct('<13I12s')
Reply = namedtuple('Reply', 'mask corrected held bouncing chip flag erased error selected')
BLOCK = 128 << 10
PAGE = 2048
BLANK = b'\xff' * BLOCK
EMPTY_PAGE = BLANK[:PAGE]
ANCHOR = b'\x27\x05\x19\x56' + BLANK[4:]
TARGET = bytes(range(256)) * 8 + BLANK[PAGE:]
MAIN, RECOVERY, OTA = 0x00200000 // PAGE, 0x08a00000 // PAGE, 0x0ab00000 // PAGE
NAMES = (b'', b'ota:kernel', b'ota:kernel2', b'ota:backup')

# Independent of nand_profiles.h: FiiO driver ECC width and rejected codes.
ECC = dict.fromkeys((0x0bf2, 0xa1e2, 0xa1e5, 0xba72, 0xc222, 0xc226, 0xc2a6, 0xc832,
                     0xc852, 0xc892, 0xc8d2, 0xc952, 0xcd72, 0xe522, 0xe572), (2, (2, 3))) | {
    0x0b12: (4, (15,)),
    0x2c24: (3, (2,)),
    0x9ca1: (2, (3,)),
    0xc8b2: (3, (7,)),
    0xe5b2: (3, (2, 4, 6, 7)),
    0xe5f2: (3, (2, 4, 6, 7)),
}
TWO_PLANE = {0x2c24, 0xba72, 0xc222, 0xe522, 0xe572, 0xe5f2}


def digest(data):
    return sha256(data).digest()


def record(flag):
    return NAMES[flag].ljust(256, b' ').ljust(PAGE, b'\xff')


def sample(value):
    return next(value) if hasattr(value, '__next__') else value


class Board:
    def __init__(self, probe='reader', chip=0xc892):
        self.uc = u = Uc(UC_ARCH_MIPS, UC_MODE_MIPS32 | UC_MODE_LITTLE_ENDIAN)
        u.mem_map(MAIL, 0x4000)
        u.mem_map(READBACK, 2 << 20)
        u.mem_map(INCOMING, BLOCK)
        u.mem_map(0x00a00000, BLOCK)
        u.mem_map(0x10000000, 0x1000)
        u.mem_write(0x10000020, b'\xff' * 4)
        u.mmio_map(0x10002000, 0x1000, self.tcu_read, None, self.tcu_write, None)
        u.mmio_map(0x10010000, 0x1000, self.gpio_read, None, self.gpio_write, None)
        u.mmio_map(0x13440000, 0x2000, self.sfc_read, None, self.sfc_write, None)
        u.mem_write(ENTRY & 0x1fffffff, (BUILD / (probe + '.bin')).read_bytes())
        self.chip = chip
        self.partition = {'mainKernel': (16, 80), 'mainos': (80, 1104),
                          'recoveryKernel': (1104, 1168), 'recovery': (1168, 1368),
                          'ota': (1368, 1369), 'mac': (1376, 1384), 'userdata': (1384, 2048),
                          'stockSpl': (0, 1), 'customSpl': (0, 1), 'reader': (0, 0)}[probe]
        self.addressed_id = None
        self.keys = 0
        self.watchdog = []
        self.pages = {MAIN: ANCHOR[:PAGE], OTA: record(1)}
        self.markers, self.status = {}, {}
        self.regs, self.features = {}, {0xa0: 0x38, 0xb0: 0x10, 0xc0: 0}
        self.commands, self.changes, self.reads = [], [], []
        self.enabled = False
        self.failure = ''
        self.nonce = 0xe5a60110

    def tcu_write(self, uc, offset, size, val, data):
        assert size == 4 and offset in (0x3c, 0, 4, 8, 12)
        assert not int.from_bytes(uc.mem_read(0x10000020, 4), 'little') & (1 << 18)
        self.watchdog.append((offset, val))

    def tcu_read(self, uc, offset, size, data):
        assert offset == 4 and size == 4
        return 0 if self.failure == 'watchdog' else dict(self.watchdog)[4]

    def gpio_read(self, uc, offset, size, data):
        assert offset == 0x100 and size == 4
        return 0xffffffff ^ sample(self.keys)

    def gpio_write(self, uc, offset, size, val, data):
        if offset < 0x400:
            assert val == 0xe000 and offset in (0x134, 0x124, 0x118, 0x198, 0x184)
        else:
            assert val == 0x3f0000 and offset in (0x418, 0x428, 0x438, 0x448)

    def sfc_read(self, uc, offset, size, data):
        if offset == 0x68:
            return 0x1c  # END | TREQ | RREQ
        if offset == 0x1000:
            return next(self.fifo)
        return self.regs.get(offset, 0)

    def plane(self, page):
        return 4096 if self.chip in TWO_PLANE and page & 64 else 0

    def sfc_write(self, uc, offset, size, val, data):
        regs = self.regs
        regs[offset] = val
        if offset == 0x1000 and self.commands:
            if self.commands[-1] == 0x1f:
                assert self.arg == 0xa0
                if self.chip == 0xc892 and self.features[0xb0] & 8:
                    return  # Power Lock Down: BP is frozen even when it is zero.
                if self.failure != ('relock' if val else 'unlock'):
                    self.features[0xa0] = val
            elif self.commands[-1] == 0x02:
                self.load += struct.pack('<I', val)
        if offset != 0x64 or val != 1:
            return
        descriptor = 0x800 + (regs[0x7c] & 63) * 16
        xfer = regs[descriptor + 4]
        cmd, width = xfer & 255, xfer >> 26
        # Decode the actual argument selector, including PROGRAM LOAD.
        self.arg = arg = regs[0x80 + (regs[descriptor] & 15) * 4]
        self.commands.append(cmd)
        if cmd == 0xff:
            self.features[0xc0] = 0
        elif cmd == 0x66:
            assert self.chip == 0xc892 and self.features == {0xa0: 0, 0xb0: 0x19, 0xc0: 0}
        elif cmd == 0x99:
            assert self.commands[-2] == 0x66
            if self.failure != 'reset':
                self.features[0xa0] = 0x38
                self.features[0xb0] = 0 if self.failure == 'reset-ecc' else 0x10
                if self.failure == 'reset-id':
                    self.addressed_id = 0xe5b2
        elif cmd == 0x9f:
            assert width in (0, 1)
            chip = self.addressed_id if width and self.addressed_id is not None else self.chip
            self.fifo = iter([int.from_bytes(chip.to_bytes(2, 'big'), 'little')])
        elif cmd == 0x0f:
            self.fifo = iter([self.features[arg]])
        elif cmd == 0x13:
            assert width == 3 and arg < 2048 * 64
            self.page = arg
            self.reads.append(arg)
            self.features[0xc0] = sample(self.status.get(arg, 0))
        elif cmd == 0x0b:
            assert width == (3 if self.chip == 0xc8b2 else 2)
            assert arg & 4096 == self.plane(self.page)
            if arg & ~4096 == PAGE:
                assert self.page % 64 < 2 and regs[0x2c] == 4
                self.fifo = iter([sample(self.markers.get(self.page, 255))])
            else:
                assert arg & ~4096 == 0 and regs[0x2c] == PAGE
                value = sample(self.pages.get(self.page, EMPTY_PAGE))
                self.fifo = iter(struct.unpack('<512I', value))
        elif cmd == 0x06:
            assert not self.features[0xa0] & 0x7e and self.features[0xb0] & 0x10
            self.enabled = True
        elif cmd == 0x02:
            assert self.enabled and width == 2
            self.load_column = arg
            self.load = bytearray()
        elif cmd in (0x10, 0xd8):
            assert width == 3 and self.enabled
            assert self.partition[0] <= arg // 64 < self.partition[1]
            self.enabled = False
            self.changes.append((cmd, arg))
            if cmd == 0xd8:
                assert arg % 64 == 0
                for p in range(arg, arg + 64):
                    self.pages.pop(p, None)
                self.features[0xc0] = 4 if self.failure == 'erase' else 0
            else:
                assert self.load_column == self.plane(arg) and len(self.load) == PAGE
                assert arg not in self.pages
                self.pages[arg] = bytes(PAGE) if self.failure == 'verify' else self.load
                self.features[0xc0] = 8 if self.failure == 'program' else 0
        else:
            assert cmd == 0x1f

    def start(self):
        u = self.uc
        u.reg_write(UC_MIPS_REG_SP, STOP + 0x100)
        u.reg_write(UC_MIPS_REG_RA, STOP)
        u.emu_start(ENTRY, STOP)
        assert u.reg_read(UC_MIPS_REG_PC) == STOP
        assert u.reg_read(UC_MIPS_REG_SP) == STOP + 0x100

    def step(self, command, index, chip=None):
        self.nonce += 1
        args = (self.nonce, command, index, self.chip if chip is None else chip)
        self.uc.mem_write(MAIL, MESSAGE.pack(0x31514552, *args, *([0] * 8), b''))
        self.start()
        reply = MESSAGE.unpack(self.uc.mem_read(MAIL, 64))
        assert reply[:5] == (0x314e4f44, *args)
        return Reply(*reply[5:])

    def approve(self, index, *, before=BLANK, data=TARGET, boot=BLANK, flag=1,
                slot=1, anchor=ANCHOR, after=None):
        approval = struct.pack('<III32s32s32s32sI', index, index ^ 0xffffffff, flag,
                               digest(before), digest(data) if after is None else after,
                               digest(boot), digest(anchor), slot)
        self.uc.mem_write(INCOMING, data)
        self.uc.mem_write(MAIL + 64, approval)

    def write(self, index, **kwargs):
        self.approve(index, **kwargs)
        return self.step(WRITE, index)
