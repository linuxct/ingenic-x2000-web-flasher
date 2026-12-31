# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the linked RAM binaries with synthetic NAND, never USB."""
import os
from pathlib import Path
import struct
import unittest

from interrupted import DEC, MAR, JUL, blocks
from model import (ANCHOR, BLANK, BLOCK, Board, ECC, EMPTY_PAGE, MAIN, MAIL, NAMES, OTA,
                   PAGE, READ, READBACK, REBOOT, RECOVERY, SCAN, TARGET, WRITE, digest, record)

ROOT = RECOVERY + 64 * 64
MASK_ROM, POWER_OFF = 0x52534355, 0x52534350
CPM_SLPC, CPM_CPSPR = 0x100000cc, 0x10000034
SW_BOOT = 0x42575300
DEC_STOCK = bytes.fromhex('fe425319de192ce1bbefe1065e419ad7fb054343d48e98db7bdfac9d98d93123')
DEC_CUSTOM = bytes.fromhex('932d6712987c736eaf49dec096785cf8bbde138bbf99668cb4ec6aa449d91237')
MAR_STOCK = bytes.fromhex('7d1b3acebff8c0f782c21d226a8177bdf25ab448b268ce168bd9d93226d3134b')
MAR_CUSTOM = bytes.fromhex('f1361790dca9fcb76962981c4a95ffc09f38ab87205a305c6f2e5fb44e2587db')
JUL_STOCK = bytes.fromhex('4e39b12b5f6162194bf68b3e443ac2e89db527a916d5c1f9667874dc87ff29f2')
JUL_CUSTOM = bytes.fromhex('728832ceaa969d1c2ad1cb3c5cc1e9e3ff1efe08c30d53086483c08e55050a6b')
SOURCES = (DEC_STOCK, DEC_CUSTOM, MAR_STOCK, MAR_CUSTOM, JUL_STOCK, JUL_CUSTOM)
TRANSITIONS = {
    DEC_STOCK: (DEC_CUSTOM, MAR_STOCK, MAR_CUSTOM, JUL_STOCK, JUL_CUSTOM),
    DEC_CUSTOM: (DEC_STOCK, MAR_STOCK, MAR_CUSTOM, JUL_STOCK, JUL_CUSTOM),
    MAR_STOCK: (MAR_CUSTOM, JUL_STOCK, JUL_CUSTOM),
    MAR_CUSTOM: (MAR_STOCK, JUL_STOCK, JUL_CUSTOM),
    JUL_STOCK: (JUL_CUSTOM,),
    JUL_CUSTOM: (JUL_STOCK,),
    digest(BLANK): (JUL_STOCK,),
}
SCOPES = {'recoveryKernel': (0, 63), 'recovery': (64, 263), 'stockSpl': (264, 264),
          'customSpl': (264, 264), 'mainKernel': (280, 343), 'mainos': (344, 1367),
          'ota': (1368, 1368), 'mac': (1376, 1383), 'userdata': (1384, 2047)}


def selector(flag):
    return record(flag) + BLANK[PAGE:]


def put_boot(board, block):
    for p in range(64):
        board.pages[p] = block[p * PAGE:(p + 1) * PAGE]


def crc7(data):
    value = 0
    for byte in data:
        for i in reversed(range(8)):
            feedback = (value >> 6) ^ (byte >> i)
            value = ((value << 1) & 0x7f) ^ (9 if feedback & 1 else 0)
    return value


def variant(stock, change=0x2940):
    # Recompute the ROM checks even for forged signatures and tables.
    image = bytearray(stock)
    image[change] ^= 1
    end = int.from_bytes(image[12:14], 'little')
    image[9] = crc7(image[0x800:end])
    image[15] = crc7(image[:15])
    return bytes(image)


def propose(board, index, source, after):
    # Untrusted approvals can name any digest, including a real boot image
    # not present in the model. The probe must still check physical NAND.
    board.approve(index, after=after)
    board.uc.mem_write(MAIL + 64 + 76, source)
    if index == 264:
        board.uc.mem_write(MAIL + 64 + 12, source)
    return board.step(WRITE, index)


class Probes(unittest.TestCase):
    def no_unlock(self, board):
        self.assertNotIn(0x1f, board.commands)
        self.assertFalse(board.changes)

    def test_scopes_and_forbidden_commands(self):
        indices = {265, 279, 1369, 1375, 2048, 0xffffffff, *(i for bounds in SCOPES.values() for i in bounds)}
        for name, (first, last) in SCOPES.items():
            b = Board(name)
            for i in sorted(indices):
                if first <= i <= last:
                    continue
                with self.subTest(probe=name, index=i):
                    self.assertEqual(b.write(i).error, 1)
            for command in (READ, SCAN, REBOOT, MASK_ROM, POWER_OFF, 0x32544553, 0x59414c50, 0x52454357):
                b.approve(first)
                self.assertEqual(b.step(command, first).error, 1)
            self.no_unlock(b)
            self.assertFalse(b.watchdog)
        b = Board()
        for command in (WRITE, 0x32544553, 0x59414c50, 0x52454357):
            b.approve(64)
            self.assertEqual(b.step(command, 64).error, 1)
        self.no_unlock(b)

    def test_linux_handoff_consumed_once_and_protection_verified(self):
        for slpc, scratch, lock, failure, error in (
                (SW_BOOT, 0x3535, 0, '', 0), (0, 0x3535, 0, '', 25),
                (SW_BOOT, 0x1a1a, 0, '', 25), (SW_BOOT | 2, 0x3535, 0, '', 25),
                (SW_BOOT, 0x3535, 0x80, '', 25), (SW_BOOT, 0x3535, 0, 'relock', 15)):
            b = Board()
            b.uc.mem_write(CPM_SLPC, struct.pack('<I', slpc))
            b.uc.mem_write(CPM_CPSPR, struct.pack('<I', scratch))
            b.features[0xa0] = lock
            b.failure = failure
            self.assertEqual(b.step(READ, 264, 0).error, error)
            self.assertFalse(b.changes or b.watchdog)
            self.assertNotIn(6, b.commands)  # WREN
            self.assertEqual(b.commands.count(0x1f), int(error != 25))
            self.assertEqual(b.features[0xa0], lock if error else 0x38)
            if slpc == SW_BOOT:
                self.assertEqual(b.uc.mem_read(CPM_SLPC, 4), bytes(4))
                b.failure = ''
                b.features[0xa0] = 0
                self.assertEqual(b.step(READ, 264, 0).error, 25)

    def test_linux_handoff_only_restores_documented_power_on_locks(self):
        bp = {0x0b12, 0xa1e5, 0xba72, 0xc222, 0xc226, 0xc2a6, 0xc832, 0xc852, 0xc892,
              0xc8b2, 0xc8d2, 0xc952, 0xe522, 0xe572, 0xe5b2, 0xe5f2}
        for chip in ECC:
            with self.subTest(chip=hex(chip)):
                lock = 0x38 if chip in bp else 0x7c if chip in (0x2c24, 0xcd72) else 0
                b = Board(chip=chip)
                b.uc.mem_write(CPM_SLPC, struct.pack('<I', SW_BOOT))
                b.uc.mem_write(CPM_CPSPR, struct.pack('<I', 0x3535))
                b.features[0xa0] = 0
                self.assertEqual(b.step(READ, 264, 0).error, 0 if lock else 25)
                self.assertEqual(b.features[0xa0], lock)
                self.assertEqual(b.commands.count(0x1f), int(bool(lock)))
                self.assertNotIn(6, b.commands)
                self.assertFalse(b.changes or b.watchdog)

    def test_m7_linux_power_lock_requires_reset_and_full_power_on_state(self):
        for fault in ('', 'reset', 'reset-ecc', 'reset-id'):
            with self.subTest(fault=fault):
                b = Board()
                b.uc.mem_write(CPM_SLPC, struct.pack('<I', SW_BOOT))
                b.uc.mem_write(CPM_CPSPR, struct.pack('<I', 0x3535))
                b.features.update({0xa0: 0, 0xb0: 0x19})
                b.failure = fault
                self.assertEqual(b.step(READ, 264, 0).error, 15 if fault else 0)
                self.assertEqual(b.commands.count(0x99), 1)
                self.assertNotIn(6, b.commands)
                self.no_unlock(b)
                if fault:
                    self.assertFalse(b.reads)
                else:
                    self.assertEqual(b.features[0xa0], 0x38)
                    self.assertEqual(b.features[0xb0], 0x10)

    def test_mask_rom_is_explicit_and_never_armed_on_fault(self):
        for cmd in (MASK_ROM, POWER_OFF):
            b = Board()
            self.assertEqual(b.step(cmd, 2).error, 9)
            self.assertEqual(b.step(cmd, 1, 0).error, 1)
            self.assertFalse(b.watchdog)
            self.no_unlock(b)
        for action, failure in ((MASK_ROM, ''), (REBOOT, ''), (MASK_ROM, 'watchdog')):
            b = Board()
            b.failure = failure
            self.assertEqual(b.step(action, 1).error, 33 if failure else 0)
            expected = SW_BOOT | 2 if action == MASK_ROM and not failure else 0
            self.assertEqual(b.uc.mem_read(CPM_SLPC, 4), struct.pack('<I', expected))
            self.assertEqual(b.watchdog[-1], (4, 1))
            self.no_unlock(b)

    def test_shutdown_needs_matching_ack_and_is_not_replayable(self):
        for fault in ('', 'nonce', 'command', 'clock', 'write-enable', 'latch', 'usb-power'):
            b = Board()
            writes = []
            def read(uc, off, size, data):
                if off == 0:
                    return 0 if fault == 'clock' else 0x80
                if off == 0x20:
                    if fault == 'usb-power':
                        return 1
                    return 0 if fault == 'latch' else dict(writes).get(off, 0)
                self.assertEqual(off, 0x3c)
                return 0 if fault == 'write-enable' else 1 << 31

            def write(uc, off, size, value, data):
                if off == 0x3c:
                    self.assertEqual(value, 0xa55a)
                else:
                    writes.append((off, value))

            b.uc.mmio_map(0x10003000, 0x1000, read, None, write, None)
            self.assertEqual(b.step(POWER_OFF, 1).error, 35 if fault == 'clock' else 0)
            self.assertFalse(writes)
            if fault in ('nonce', 'command'):
                b.uc.mem_write(MAIL + (4 if fault == 'nonce' else 8), bytes(4))
            b.start()
            b.start()
            expected = [(0x24, 0x7fe0), (0x28, 0x800), (0x30, 0), (0x2c, 0), (0, 0x81), (0x20, 1)]
            self.assertEqual(writes, expected if fault in ('', 'latch') else [])
            latched = fault in ('', 'usb-power')
            self.assertEqual(bytes(b.uc.mem_read(MAIL, 4)), b'PWR1' if latched else b'DON1')
            if fault == 'latch':
                self.assertEqual(b.uc.mem_read(MAIL + 48, 4), struct.pack('<I', 35))
            self.assertFalse(b.watchdog)
            self.no_unlock(b)

    def test_first_last_physical_addresses_and_pending_selector(self):
        for name, limits in SCOPES.items():
            if name in ('stockSpl', 'customSpl', 'ota'):
                continue
            b = Board(name, 0xc222)
            slot = 2 if name == 'mainKernel' else 1
            if slot == 2:
                b.pages[RECOVERY] = b.pages.pop(MAIN)
            b.pages[OTA] = record(2)
            for i in limits:
                page = (RECOVERY + 64 * i) if i < 264 else (MAIN + 64 * (i - 280)) if i < 1368 else i * 64
                with self.subTest(probe=name, index=i):
                    reply = b.write(i, flag=2, slot=slot)
                    self.assertEqual((reply.error, reply.erased, reply.flag), (0, 1, 2))
                    self.assertEqual(b.changes[-2:], [(0xd8, page), (0x10, page)])
                    self.assertEqual(b.uc.mem_read(READBACK, BLOCK), TARGET)
                    self.assertEqual(b.features[0xa0], 0x38)
                    self.assertEqual(b.pages[OTA], record(2))

    def test_discovery_sparse_reads_and_invalid_requests(self):
        b = Board()
        b.addressed_id = 0xffff
        first = b.step(READ, 264, 0)
        self.assertEqual((first.chip, first.error), (b.chip, 0))
        self.assertEqual(b.step(READ, 272).error, 0)
        b.status[0] = 0x10
        self.assertEqual(b.step(READ, 264).error, 24)
        for i in (0, 272, 280):
            self.assertEqual(b.step(READ, i, 0).error, 1)
        for i in (1, 2048, 0xfffffff8, 255 << 16, 264 | 1 << 16, 1 << 24):
            self.assertEqual(b.step(READ, i).error, 1)
        for i in (8, 264, 288, 1369, 1377, 1392, 2048):
            self.assertEqual(b.step(SCAN, i).error, 1)
        b.pages[RECOVERY + 64] = TARGET[:PAGE]
        b.pages[RECOVERY + 7 * 64] = ANCHOR[:PAGE]
        b.markers[RECOVERY] = 0
        b.status[RECOVERY + 7 * 64 + 2] = 0x10
        reply = b.step(READ, 0x7d << 16)
        self.assertEqual((reply.error, reply.mask, reply.corrected), (0, 2, 1))
        self.assertEqual(b.uc.mem_read(READBACK, BLOCK * 2), TARGET + ANCHOR)
        self.assertNotIn(RECOVERY, b.reads)
        b.pages[MAIN + 1087 * 64] = TARGET[:PAGE]
        self.assertEqual(b.step(READ, 1360 | 0x7f << 16).error, 0)
        self.assertEqual(b.uc.mem_read(READBACK, BLOCK), TARGET)
        self.no_unlock(b)

    def test_extended_maps_and_sparse_reads(self):
        for start, count in ((1368, 8), (1376, 8), (1384, 664)):
            b = Board()
            last = start + count - 1
            b.markers[(start + 1) * 64] = 0xfe
            b.markers[last * 64] = 0
            b.uc.mem_write(READBACK, b'\xff' * 84)
            self.assertEqual(b.step(SCAN, start).error, 0)
            expected = bytearray((count + 31) // 32 * 4)
            expected[0] = 2
            expected[count // 8 - 1] |= 128
            self.assertEqual(b.uc.mem_read(READBACK, len(expected)), expected)
            del b.markers[last * 64]
            b.pages[last * 64] = TARGET[:PAGE]
            self.assertEqual(b.step(READ, (last - 7) | (0x7f << 16)).error, 0)
            self.assertEqual(b.uc.mem_read(READBACK, BLOCK), TARGET)
            self.no_unlock(b)

    def test_exact_selector_repair_and_acknowledgement(self):
        b = Board()
        del b.pages[OTA]
        reply = b.step(READ, 1368 | (0xfe << 16))
        self.assertEqual((reply.error, reply.flag, reply.selected.rstrip(b'\0')), (0, 4, b'erased'))
        self.assertEqual(b.step(REBOOT, 4).error, 9)
        self.assertFalse(b.watchdog)
        for probe in SCOPES.keys() - {'ota'}:
            b = Board(probe)
            del b.pages[OTA]
            self.assertEqual(b.write(SCOPES[probe][0], flag=4).error, 8)
            self.no_unlock(b)
        for old, new in ((4, 1), (1, 2), (2, 3)):
            b = Board('ota')
            before = BLANK if old == 4 else selector(old)
            b.pages[OTA] = before[:PAGE]
            reply = b.write(1368, before=before, data=selector(new), flag=old)
            self.assertEqual((reply.error, reply.flag, reply.erased), (0, old, 1))
            self.assertEqual(b.changes, [(0xd8, OTA), (0x10, OTA)])
            self.assertEqual(b.uc.mem_read(READBACK, BLOCK), selector(new))

    def test_selector_blocks_extra_data_and_fixed_addresses_never_retry(self):
        b = Board('ota')
        for data in (BLANK, TARGET, selector(2)[:-1] + b'X', NAMES[1].ljust(BLOCK, b'\xff')):
            self.assertEqual(b.write(1368, before=selector(1), data=data).error, 8)
        b.pages[OTA + 8 * 64 - 1] = bytes(PAGE)
        self.assertEqual(b.write(1368, before=selector(1), data=selector(2)).error, 8)
        self.no_unlock(b)
        for probe, index, before, data in (('ota', 1368, selector(1), selector(2)),
                                            ('mac', 1383, BLANK, TARGET)):
            b = Board(probe)
            b.failure = 'program'
            reply = b.write(index, before=before, data=data)
            self.assertEqual((reply.error, reply.erased), (13, 1))
            self.assertEqual(b.changes, [(0xd8, index * 64), (0x10, index * 64)])
            self.assertEqual(b.features[0xa0], 0x38)

    def test_selector_watchdog_and_button_echo(self):
        for flag in (1, 2, 3):
            b = Board()
            b.pages[OTA] = record(flag)
            b.keys = 0x8000 if flag == 1 else 0
            b.status[OTA + 4] = 0x10
            self.assertEqual(b.step(REBOOT, 1 + flag % 3).error, 9)
            self.assertFalse(b.watchdog)
            reply = b.step(REBOOT, flag)
            self.assertEqual((reply.error, reply.flag, reply.held, reply.corrected, reply.mask),
                             (0, flag, b.keys, 0, 0))
            self.assertEqual(reply.selected.rstrip(b'\0'), NAMES[2 if b.keys else flag])
            self.assertEqual(b.watchdog, [(0x3c, 65536), (4, 0), (8, 0), (0, 1024), (12, 26), (4, 1)])
            self.no_unlock(b)
        b.failure = 'watchdog'
        self.assertEqual(b.step(REBOOT, 3).error, 33)

    def test_all_factory_profiles(self):
        # Feed every permissible high nibble, including reserved bits beyond
        # the ECC field; fail codes on either marker load must stop the read.
        for chip, (width, failed) in ECC.items():
            with self.subTest(chip=hex(chip)):
                b = Board(chip=chip)
                p = ROOT + 64
                request = 64 | (0xfd << 16)
                mask = (1 << width) - 1
                valid = [v for v in range(16) if v & mask not in failed]
                b.pages[p] = TARGET[:PAGE]
                b.status[p] = iter([0x10, 0, 0, 0])
                for i, nibble in enumerate(valid):
                    b.status[p + 2 + i] = nibble << 4
                reply = b.step(READ, request)
                self.assertEqual((reply.error, reply.mask, reply.corrected),
                                 (0, 1, 1 + sum(bool(n & mask) for n in valid)))
                self.assertEqual(b.reads.count(p), 4)
                self.assertEqual(b.uc.mem_read(READBACK, BLOCK), TARGET)
                for code in failed:
                    b.status[p] = iter([0, code << 4])
                    reply = b.step(READ, request)
                    self.assertEqual((reply.error, reply.bouncing), (28, p * 256 + (code << 4)))
                self.no_unlock(b)
                b = Board('recovery', chip)
                self.assertEqual(b.write(65).error, 0)
                self.assertEqual(b.changes, [(0xd8, p), (0x10, p)])

    def test_markers_are_not_ecc_and_page_one_is_only_a_guard(self):
        for index, first, count in ((0, RECOVERY, 264), (280, MAIN, 1088)):
            b = Board()
            b.markers[first] = iter([0xaa00, 0x1200])
            b.status[first] = 0x20
            b.markers[first + 64 + 1] = 0
            b.markers[first + 64 * (count - 1)] = 0xfe
            b.status[first + 128] = 0x20
            reply = b.step(SCAN, index)
            self.assertEqual((reply.error, reply.mask, reply.corrected), (0, 0, 0))
            size = (count + 31) // 32 * 4
            expected = bytearray(size)
            expected[0], expected[count // 8 - 1] = 1, 128
            self.assertEqual(b.uc.mem_read(READBACK, size), expected)
            self.assertEqual(b.reads.count(first), 2)
            self.assertNotIn(first + 65, b.reads)
            self.assertEqual(b.step(READ, index | (0xfd << 16)).error, 6)
            b.markers[first] = iter([0, 1])
            self.assertEqual(b.step(SCAN, index).error, 16)
            self.no_unlock(b)

    def test_unsupported_and_changed_chip(self):
        for chip in (0, 0xffff, 0x1234):
            for probe in ('reader', *SCOPES):
                b = Board(probe, chip)
                reply = b.step(READ, 264) if probe == 'reader' else b.write(SCOPES[probe][0])
                self.assertEqual((reply.error, reply.erased), (3, 0))
                self.no_unlock(b)
        b = Board('recovery')
        b.addressed_id = 0xe5b2  # Never try a different ID after identifying this part.
        reply = b.write(64)
        self.assertEqual((reply.chip, reply.error, b.commands.count(0x9f)), (0xe5b2, 1, 1))
        b.addressed_id = None
        for chip in (0, 0xc222, 0xe5b2):
            b.approve(64)
            self.assertEqual(b.step(WRITE, 64, chip).error, 1)
        self.no_unlock(b)

    def test_approval_is_consumed_even_on_failure(self):
        b = Board('recovery')
        b.approve(64)
        b.uc.mem_write(MAIL + 68, bytes(4))
        self.assertEqual(b.step(WRITE, 64).error, 1)
        b.approve(64)
        self.assertEqual(b.step(WRITE, 65).error, 1)
        self.assertEqual(b.step(WRITE, 64).error, 1)
        b.approve(64, flag=3)
        self.assertEqual(b.step(WRITE, 64).error, 9)
        b.pages[OTA] = record(3)
        b.start()  # No fresh request.
        self.assertEqual(b.step(WRITE, 64).error, 1)
        self.no_unlock(b)
        self.assertEqual(b.write(64, flag=3).error, 0)
        b.start()
        self.assertEqual(b.step(WRITE, 64).error, 1)
        self.assertEqual(len(b.changes), 2)

    def test_no_unlock_on_source_or_metadata_faults(self):
        for field, page, value, error in (
                ('features', 0xa0, 0, 25), ('features', 0xb0, 0, 4),
                ('pages', OTA, record(2)[:-1] + b'X', 8), ('pages', OTA + 63, bytes(PAGE), 8),
                ('markers', OTA + 1, iter([255, 0]), 16), ('markers', 0, 0, 6),
                ('markers', ROOT + 1, 0, 6), ('markers', ROOT, iter([0, 255]), 16),
                ('status', 1, 0x10, 24), ('status', OTA + 3, 0x20, 28),
                ('status', ROOT + 63, 0x20, 28), ('status', MAIN + 10, 0x20, 28),
                ('pages', MAIN, EMPTY_PAGE, 32), ('pages', 0, bytes(PAGE), 31),
                ('pages', ROOT + 5, bytes(PAGE), 29)):
            with self.subTest(field=field, page=page):
                b = Board('recovery')
                getattr(b, field)[page] = value
                reply = b.write(64)
                self.assertEqual((reply.error, reply.erased), (error, 0))
                self.no_unlock(b)
        b = Board('recovery')
        self.assertEqual(b.write(64, after=bytes(32)).error, 30)
        self.assertEqual(b.write(64, data=BLANK).error, 30)
        self.no_unlock(b)

    def test_torn_boot_requires_exact_stream_and_pinned_slot(self):
        b = Board('recoveryKernel')
        for page in (0, 11):  # unknown program prefix or substituted table
            b.pages[page] = bytes(PAGE)
            image = bytearray(BLANK)
            image[page * PAGE:(page + 1) * PAGE] = bytes(PAGE)
            self.assertEqual(b.write(0, boot=image).error, 7)
            del b.pages[page]
        for slot in (0, 2, 3):
            self.assertEqual(b.write(0, slot=slot).error, 32)
        b.pages[RECOVERY] = ANCHOR[:PAGE]
        self.assertEqual(b.write(0, slot=2, before=ANCHOR).error, 32)
        b.markers[MAIN] = 0
        b.status[MAIN] = 0x20
        self.assertEqual(b.write(1).error, 32)
        b.pages[MAIN + 64] = ANCHOR[:PAGE]
        self.assertEqual(b.write(1, anchor=TARGET).error, 32)
        self.no_unlock(b)
        self.assertEqual(b.write(1).error, 0)
        self.assertEqual(b.changes, [(0xd8, RECOVERY + 64), (0x10, RECOVERY + 64)])

    def test_reader_rejects_unknown_layout_and_unbootable_e5b2(self):
        b = Board(chip=0xe5b2)
        self.assertEqual(b.step(READ, 264, 0).error, 0)  # erased; repair is possible
        self.assertEqual(b.step(REBOOT, 1).error, 31)
        self.assertFalse(b.watchdog)
        b.pages[11] = bytes(PAGE)
        self.assertEqual(b.step(READ, 264, 0).error, 7)
        self.no_unlock(b)

    def test_proposed_spl_transitions_without_private_images(self):
        # A bad physical marker distinguishes a policy-eligible proposal
        # (which must then fail NAND validation) from an ineligible one.
        for chip in (0xc892, 0xe5b2):
            for name, targets in (('stockSpl', (DEC_STOCK, MAR_STOCK, JUL_STOCK)),
                                  ('customSpl', (DEC_CUSTOM, MAR_CUSTOM, JUL_CUSTOM))):
                b = Board(name, chip)
                b.markers[0] = 0
                for source, allowed in TRANSITIONS.items():
                    if chip == 0xe5b2 and source in (DEC_STOCK, DEC_CUSTOM):
                        allowed = (JUL_STOCK,)
                    for target in SOURCES:
                        with self.subTest(chip=chip, probe=name, source=source.hex(), target=target.hex()):
                            error = 30 if source == target else 6 if target in allowed and target in targets else 31
                            self.assertEqual(propose(b, 264, source, target).error, error)
                self.no_unlock(b)

    def test_ordinary_writers_require_chip_compatible_boot(self):
        for name, (index, _) in SCOPES.items():
            if index == 264:
                continue
            b = Board(name, 0xe5b2)
            b.markers[0] = 0
            for source in SOURCES:
                with self.subTest(probe=name, source=source.hex()):
                    error = 31 if source in (DEC_STOCK, DEC_CUSTOM) else 6
                    self.assertEqual(propose(b, index, source, digest(TARGET)).error, error)
            self.no_unlock(b)

    def test_torn_spl_is_july_stock_only_and_tail_must_be_erased(self):
        b = Board('stockSpl')
        self.assertEqual(b.write(264).error, 31)
        self.assertEqual(b.write(264, after=DEC_STOCK).error, 31)
        self.assertEqual(b.write(264, after=MAR_STOCK).error, 31)
        self.assertEqual(b.write(264, before=TARGET, after=JUL_STOCK).error, 31)
        self.assertEqual(propose(b, 264, DEC_CUSTOM, DEC_STOCK).error, 31)
        b.pages[MAIN - 1] = bytes(PAGE)
        self.assertEqual(b.write(264, after=JUL_STOCK).error, 31)
        del b.pages[MAIN - 1]
        self.assertEqual(b.write(264, after=JUL_STOCK, slot=0).error, 32)
        self.assertEqual(b.write(264, after=JUL_STOCK).error, 30)
        self.no_unlock(b)
        b = Board('customSpl')
        for target in (digest(TARGET), DEC_CUSTOM, MAR_CUSTOM, JUL_CUSTOM):
            self.assertEqual(b.write(264, after=target).error, 31)
        self.no_unlock(b)

    def test_corrected_data_drift_and_confirmed_readback(self):
        for page, first, error in ((OTA, record(1), 9), (MAIN, ANCHOR[:PAGE], 32), (ROOT, EMPTY_PAGE, 29)):
            b = Board('recovery')
            b.pages[page] = iter([first, bytes(PAGE)])
            b.status[page] = 0x10
            self.assertEqual(b.write(64).error, error)
            self.no_unlock(b)
        b = Board()
        b.pages[ROOT] = iter([EMPTY_PAGE, bytes(PAGE)])
        b.status[ROOT] = 0x10
        self.assertEqual(b.step(READ, 64 | (0xfe << 16)).error, 29)
        b = Board('recovery')
        b.status = {OTA + 3: 0x10, MAIN + 2: 0x10, ROOT + 4: 0x10}
        reply = b.write(64)
        self.assertEqual((reply.error, reply.mask, reply.corrected), (0, 1, 2))
        self.assertEqual([b.reads.count(p) for p in b.status], [2, 2, 4])

    def test_limited_attempts_and_protection_restored(self):
        for failure, error, attempts in (('unlock', 11, 0), ('erase', 12, 3), ('program', 13, 3),
                                         ('verify', 14, 3), ('relock', 15, 1)):
            with self.subTest(failure=failure):
                b = Board('recovery')
                b.failure = failure
                reply = b.write(64)
                self.assertEqual((reply.error, reply.erased), (error, int(attempts > 0)))
                self.assertEqual([p for cmd, p in b.changes if cmd == 0xd8], [ROOT] * attempts)
                if failure != 'relock':
                    self.assertEqual(b.features[0xa0], 0x38)
        b = Board('recovery')
        b.status[ROOT + 3] = iter([0, 0x20, 0])
        reply = b.write(64)
        self.assertEqual((reply.error, reply.bouncing), (0, 0))
        self.assertEqual(b.changes, [(0xd8, ROOT), (0x10, ROOT)] * 2)
        self.assertEqual(b.features[0xa0], 0x38)

    def test_retry_rechecks_pinned_boot_before_second_erase(self):
        b = Board('recovery')
        b.failure = 'erase'
        b.pages[63] = iter([EMPTY_PAGE, bytes(PAGE)])
        reply = b.write(64)
        self.assertEqual((reply.error, reply.erased), (31, 1))
        self.assertEqual(b.changes, [(0xd8, ROOT)])
        self.assertEqual(b.features[0xa0], 0x38)

    def test_no_retry_after_unknown_io_or_marker_drift(self):
        for field, page, values, error in (('status', ROOT, [0, 0, 1], 2),
                                            ('markers', ROOT, [255, 255, 0, 0], 6),
                                            ('markers', ROOT + 1, [255, 255, 0, 255], 16)):
            b = Board('recovery')
            getattr(b, field)[page] = iter(values)
            reply = b.write(64)
            self.assertEqual((reply.error, reply.erased), (error, 1))
            self.assertEqual(b.changes, [(0xd8, ROOT)])
            self.assertEqual(b.features[0xa0], 0x38)

    @unittest.skipUnless(any(os.environ.get(k) for k in ('SPL_STOCK_DEC', 'SPL_STOCK_MAR', 'SPL_STOCK')),
                         'optional stock mtd0 images')
    def test_compatible_code_changes_preserved_only_on_supported_pair_writes(self):
        for env, chip, probes in (('SPL_STOCK_DEC', 0xc892, ('recovery', 'mainKernel')),
                                  ('SPL_STOCK_MAR', 0xe5b2, ('recovery', 'mainKernel', 'mainos', 'recoveryKernel')),
                                  ('SPL_STOCK', 0xe5b2, ('mainos', 'recoveryKernel'))):
            if not os.environ.get(env):
                continue
            image = variant(Path(os.environ[env]).read_bytes()[:BLOCK])
            self.assertNotIn(digest(image), SOURCES)
            b = Board(chip=chip)
            put_boot(b, image)
            self.assertEqual(b.step(READ, 264, 0).error, 0)
            self.assertEqual(b.uc.mem_read(READBACK, BLOCK), image)
            self.assertEqual(b.step(REBOOT, 1).error, 0)
            for name in probes:
                with self.subTest(probe=name, chip=chip):
                    b = Board(name, chip)
                    put_boot(b, image)
                    index = SCOPES[name][0] + 1
                    reply = b.write(index, boot=image)
                    self.assertEqual((reply.error, reply.erased), (0, 1))
                    self.assertEqual(b.uc.mem_read(READBACK, BLOCK), TARGET)
                    self.assertEqual(b''.join(b.pages[p] for p in range(64)), image)
            if env == 'SPL_STOCK_DEC':
                for name in ('reader', 'recovery'):
                    b = Board(name, 0xe5b2)
                    put_boot(b, image)
                    reply = b.step(READ, 264, 0) if name == 'reader' else b.write(64, boot=image)
                    self.assertEqual(reply.error, 7)
                    self.no_unlock(b)

    @unittest.skipUnless(os.environ.get('SPL_STOCK'), 'optional verified July mtd0')
    def test_variant_cannot_authorize_spl_or_other_partition_writes(self):
        stock = Path(os.environ['SPL_STOCK']).read_bytes()[:BLOCK]
        image = variant(stock)
        for name, index, args in (
                ('stockSpl', 264, dict(before=image, data=stock)),
                ('customSpl', 264, dict(before=image, after=JUL_CUSTOM)),
                ('ota', 1368, dict(before=selector(1), data=selector(2))),
                ('mac', 1376, {}), ('userdata', 1384, {})):
            with self.subTest(probe=name):
                b = Board(name)
                put_boot(b, image)
                self.assertEqual(b.write(index, boot=image, **args).error, 7)
                self.no_unlock(b)

    @unittest.skipUnless(os.environ.get('SPL_STOCK'), 'optional verified July mtd0')
    def test_variant_requires_pinned_digest_clean_tail_and_verified_layout(self):
        stock = Path(os.environ['SPL_STOCK']).read_bytes()[:BLOCK]
        image = variant(stock)
        b = Board('recovery')
        put_boot(b, variant(stock, 0x2941))
        self.assertEqual(b.write(64, boot=image).error, 31)
        put_boot(b, image)
        b.status[MAIN - 1] = 0x10
        self.assertEqual(b.write(64, boot=image).error, 24)
        del b.status[MAIN - 1]
        b.pages[MAIN - 1] = bytes(PAGE)
        self.assertEqual(b.write(64, boot=image).error, 31)
        del b.pages[MAIN - 1]
        for offset in (0x3809, 0x3e50, 0x5800, BLOCK - 1):
            with self.subTest(offset=offset):
                forged = variant(image, offset)
                put_boot(b, forged)
                self.assertEqual(b.write(64, boot=forged).error, 7)
        for offset in (12, 15, 0x100, 0x2941):
            with self.subTest(offset=offset):
                damaged = bytearray(image)
                damaged[offset] ^= 1
                put_boot(b, damaged)
                self.assertEqual(b.write(64, boot=damaged).error, 7)
        self.no_unlock(b)

    @unittest.skipUnless(os.environ.get('SPL_STOCK_MAR'), 'optional verified March mtd0')
    def test_march_variant_is_keep_only_and_requires_the_entire_build_stamp(self):
        stock = Path(os.environ['SPL_STOCK_MAR']).read_bytes()[:BLOCK]
        image = variant(stock)
        for name, target in (('stockSpl', MAR_STOCK), ('customSpl', MAR_CUSTOM), ('stockSpl', JUL_STOCK)):
            b = Board(name, 0xe5b2)
            put_boot(b, image)
            self.assertEqual(b.write(264, boot=image, before=image, after=target).error, 7)
            self.no_unlock(b)
        for offset in (0x3833, 0x3e50, BLOCK - 1):
            # Valid ROM CRCs and the shared March/July end address are not enough.
            forged = variant(image, offset)
            b = Board('mainos', 0xe5b2)
            put_boot(b, forged)
            self.assertEqual(b.write(344, boot=forged).error, 7)
            self.no_unlock(b)

    @unittest.skipUnless(os.environ.get('SPL_STOCK_MAR') and os.environ.get('SPL_SELECTOR'),
                         'optional March mtd0 image and SDCR selector')
    def test_all_march_interrupted_prefixes_require_a_full_digest_and_july_stock(self):
        patch = Path(os.environ['SPL_SELECTOR']).read_bytes()
        images = blocks(Path(os.environ['SPL_STOCK_MAR']).read_bytes(), patch, MAR)
        b = Board('stockSpl')
        b.markers[0] = 0  # Only policy-approved repairs get as far as the physical marker.
        for image, name in zip(images, ('stock', 'custom')):
            for end in range(PAGE, 0x5801, PAGE):
                source = digest(image[:end] + BLANK[end:])
                with self.subTest(image=name, end=end):
                    self.assertEqual(propose(b, 264, source, JUL_STOCK).error, 6)
                    self.assertEqual(propose(b, 264, source, MAR_STOCK).error, 31)
                    wrong = source[:-1] + bytes([source[-1] ^ 1])
                    self.assertEqual(propose(b, 264, wrong, JUL_STOCK).error, 7)
        self.no_unlock(b)

    @unittest.skipUnless(os.environ.get('SPL_STOCK') and os.environ.get('SPL_SELECTOR'),
                         'optional July mtd0 image and SDCR selector')
    def test_real_boot_transitions_and_interrupted_prefixes(self):
        patch = Path(os.environ['SPL_SELECTOR']).read_bytes()
        images = {}
        for env, profile, stock, custom in (('SPL_STOCK_DEC', DEC, DEC_STOCK, DEC_CUSTOM),
                                             ('SPL_STOCK_MAR', MAR, MAR_STOCK, MAR_CUSTOM),
                                             ('SPL_STOCK', JUL, JUL_STOCK, JUL_CUSTOM)):
            if os.environ.get(env):
                pair = blocks(Path(os.environ[env]).read_bytes(), patch, profile)
                self.assertEqual(tuple(map(digest, pair)), (stock, custom))
                images[stock], images[custom] = pair
        jul = images[JUL_STOCK]
        for source, original in images.items():
            for target, incoming in images.items():
                if source == target:
                    continue
                with self.subTest(source=source.hex(), target=target.hex()):
                    name = 'stockSpl' if target in (DEC_STOCK, MAR_STOCK, JUL_STOCK) else 'customSpl'
                    b = Board(name)
                    put_boot(b, original)
                    reply = b.write(264, before=original, boot=original, data=incoming)
                    if target in TRANSITIONS[source]:
                        self.assertEqual((reply.error, reply.erased), (0, 1))
                        self.assertEqual([p for cmd, p in b.changes if cmd == 0xd8], [0])
                        self.assertEqual(b.uc.mem_read(READBACK, BLOCK), incoming)
                    else:
                        self.assertEqual(reply.error, 31)
                        self.no_unlock(b)

            b = Board(chip=0xe5b2)
            put_boot(b, original)
            self.assertEqual(b.step(READ, 264, 0).error, 0)
            december = source in (DEC_STOCK, DEC_CUSTOM)
            self.assertEqual(b.step(REBOOT, 1).error, 31 if december else 0)
            self.assertEqual(bool(b.watchdog), not december)
            b = Board('recovery', 0xe5b2)
            put_boot(b, original)
            self.assertEqual(b.write(64, boot=original).error, 31 if december else 0)
            if december:
                self.no_unlock(b)
                b = Board('stockSpl', 0xe5b2)
                put_boot(b, original)
                if MAR_STOCK in images:
                    self.assertEqual(b.write(264, before=original, boot=original, data=images[MAR_STOCK]).error, 31)
                    self.no_unlock(b)
                self.assertEqual(b.write(264, before=original, boot=original, data=jul).error, 0)

            torn = original[:0x5800] + BLANK[0x5800:]
            b = Board(chip=0xe5b2)
            put_boot(b, torn)
            self.assertEqual(b.step(READ, 264, 0).error, 0)
            self.assertEqual(b.step(REBOOT, 1).error, 31)
            self.assertFalse(b.watchdog)
            b = Board('stockSpl', 0xe5b2)
            put_boot(b, torn)
            for target in (DEC_STOCK, MAR_STOCK):
                if target in images:
                    self.assertEqual(b.write(264, before=torn, boot=torn, data=images[target]).error, 31)
            self.assertEqual(b.write(264, before=torn, boot=torn, data=jul, slot=0).error, 32)
            self.no_unlock(b)
            self.assertEqual(b.write(264, before=torn, boot=torn, data=jul).error, 0)
            self.assertEqual(b.uc.mem_read(READBACK, BLOCK), jul)

    @unittest.skipUnless(os.environ.get('SPL_STOCK'), 'optional verified July mtd0')
    def test_real_stock_restore_and_no_boot_retry(self):
        image = Path(os.environ['SPL_STOCK']).read_bytes()
        self.assertEqual(digest(image).hex(), JUL[0])
        for failure, error in (('erase', 12), ('', 0)):
            b = Board('stockSpl')
            b.failure = failure
            reply = b.write(264, data=image[:BLOCK])
            self.assertEqual((reply.error, reply.erased), (error, 1))
            self.assertEqual([p for cmd, p in b.changes if cmd == 0xd8], [0])
            self.assertEqual(b.features[0xa0], 0x38)
            if not error:
                self.assertEqual(b.uc.mem_read(READBACK, BLOCK), image[:BLOCK])


if __name__ == '__main__':
    unittest.main()
