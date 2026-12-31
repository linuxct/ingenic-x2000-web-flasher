# SPDX-License-Identifier: GPL-3.0-or-later
# Based on linuxct/snowsky-disc-custom-recovery 01abf6f78fc13a878989f6d14af6d4a6898c495b.
.DELETE_ON_ERROR:
CROSS ?= mipsel-linux-gnu-
PYTHON ?= python3
FLAGS := -EL -march=mips32r2 -mabi=32 -msoft-float -G0 -mno-abicalls -fno-pic \
         -ffreestanding -fno-builtin -nostdlib -fno-stack-protector -static \
         -Os -Wall -Wextra -Werror -Wframe-larger-than=512 -ffunction-sections \
         -fdata-sections -Ibuild -Wl,--build-id=none,--gc-sections
WRITERS := $(addprefix build/,mainos.bin mainKernel.bin recovery.bin recoveryKernel.bin \
                            stockSpl.bin customSpl.bin ota.bin mac.bin userdata.bin)
PROBES := build/reader.bin $(WRITERS)

.PHONY: all test FORCE
all: $(PROBES) build/ddr.bin build/diskOS-LICENSE build/discfw-LICENSE

test: all
	$(PYTHON) -B tests/test_probes.py

DISCFW := olegantonyan/discfw/6814410c44c3afe196f425423ab88cd6cff622df
DISKOS := b0hemia/diskos/e0bc4785e9011e4197d12e813d0fcd87c6f4d8b3
DRIVER := build/nand.h build/sfc.c build/sha256.h build/sha256.c
$(DRIVER): URL = $(DISCFW)/flasher-app/writer/$(@F)
build/ddr.bin: URL := $(DISKOS)/flash/disc_spl_lpddr3.bin
build/diskOS-LICENSE: URL := $(DISKOS)/LICENSE
build/discfw-LICENSE: URL := $(DISCFW)/LICENSE
build/nand.h: SHA := 9983fcd03dd4c546957bf1f437b82f45898021243a43087881fe195c2afc3b0f
build/sfc.c: SHA := 707a27ef62909c74087730b0dbfa5c83b8d8c49f446b0b1d5e30717d4bf4b2e8
build/sha256.h: SHA := dacea07a729f4114fb1078284ec7f3e37bb60d920ee9273468d9a5ce54b25240
build/sha256.c: SHA := 1b7b474fbb8c34fe875b9f4e49e1aee5452d933d2b874ed7ce3fd35dbd2144ac
build/ddr.bin: SHA := 907f4c924d5d5a733e532cd07efec58f24baa566f104ab058f59686808579fb9
build/diskOS-LICENSE: SHA := fd3cc13d72fc81a51cfc06d191ac26e3de8f3d33587ba142c89e71bd38596e06
build/discfw-LICENSE: SHA := 3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986

# Recheck cached inputs even for an incremental, offline build.
$(DRIVER) build/ddr.bin build/diskOS-LICENSE build/discfw-LICENSE: FORCE | build
	@test -f $@ || curl --retry 4 -fsSL --max-filesize 65536 https://raw.githubusercontent.com/$(URL) -o $@
	@echo '$(SHA)  $@' | sha256sum -c -

build:
	mkdir -p $@

# nand_program supplies the column in ARG0; the upstream PROGRAM LOAD
# descriptor selects ARG2 (feature address), dropping the plane bit.
build/disc-sfc.c: build/sfc.c FORCE
	@test -f $@ || sed 's/cdt(9, CDT_LINK(0, 2, 0)/cdt(9, CDT_LINK(0, 0, 0)/' $< > $@
	@echo '452746c7c20b959905db4d6c7a5bff763d422ad8d1f44e5f1690ac97f59f2b9b  $@' | sha256sum -c -

$(PROBES): boot-block.h boot-matrix.h boot-layout.h interrupted.h build/sha256.h build/sha256.c
$(WRITERS): writer.h
build/reader.bin: reader.h disc-power.h
# Keep the reader and its complete block-zero SHA tables inside the ROM window.
build/reader.bin: FLAGS += -flto
build/reader.bin: INLINE_SFC := build/disc-sfc.c
$(PROBES): build/%.bin: start.S probe.c nand_profiles.h ram.ld Makefile build/nand.h build/disc-sfc.c
	$(CROSS)gcc $(FLAGS) -Tram.ld -DPROBE_$* $(filter-out $(INLINE_SFC),$(filter %.S %.c,$^)) -o build/$*.elf
	$(CROSS)nm build/$*.elf > build/$*.symbols
	@if test '$*' = reader; then ! grep -E ' (nand_erase|nand_program|nand_set_feature)$$' build/$*.symbols; fi
	$(CROSS)objcopy -O binary build/$*.elf $@
