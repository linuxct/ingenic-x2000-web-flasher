# Ingenic X2000 Web Flasher

Embed a WebUSB installer in your firmware project's website. The supported board is the **FiiO SNOWSKY DISC** with 256 MiB SPI NAND. The X2000 USB ID alone is not proof of board compatibility. Do not use this on other boards before adding proper support for them.

[Open the local-file demo](https://linuxct.github.io/ingenic-x2000-web-flasher/) · [Example source](demo/demo.mjs) · [SDCR stock rescue](https://linuxct.github.io/snowsky-disc-custom-recovery/rescue/)

## Flash local files

Choose a trusted image for each partition you want to replace. Leave the others empty. For a backup, check **Back up selected partitions** and choose a folder. **Flash via USB** opens the device chooser. Selecting the Disc starts the job. No images are uploaded.

```js
import {createFlasher, imageFromFile} from './index.mjs';

// On file selection, before the USB click:
const mainos = await imageFromFile('mainos', fileInput.files[0]);
const job = createFlasher({images: {mainos}});

// Call directly from the click handler, without awaiting a file picker first.
flashButton.onclick = () => job.flash({onProgress: console.log});
```

`imageFromFile(key, file)` checks the image format and returns a local descriptor. Its SHA-256 binds the selection to the flash, not to the publisher. Compare it with a trusted release checksum. For `mac` you must also supply `currentSha256` as described below.

**Optional backup:** In a separate click, choose a folder with `const backupDirectory = await window.showDirectoryPicker({mode: 'readwrite'})`. Pass it to `job.flash({backupDirectory})`. Without it the flasher saves nothing. With it, a fresh `DISC-…` folder gets one `.mtd` per selected partition. A failed backup or readback stops the job before the first erase.

`manifest.json` records SHA-256, byte length and partition-relative physical block numbers. Dumps contain all good blocks in order, without spare bytes. Keep them private. The demo reads the payload from its `mainos.mtd`, `recovery.mtd` and kernel dumps and validates it like any other image. Fixed partitions still require supported contents. **A live userdata dump is for data recovery, not a fresh UBI image.**

## SPL compatibility

A MainOS-only install checks the installed SPL but **never writes it**. The flasher recognizes these complete 2 MiB images by SHA-256, independently of the selected firmware. Hashes below are abbreviated.

| FiiO SPL build | Stock | SDCR patched | Compatible DISC NAND |
| --- | --- | --- | --- |
| 2025-12-19 | `55653576e5fc` | `89b8c943b1ea` | 20 of 21, excluding `E5B2` |
| 2026-03-27 | `a877bdb11f73` | `589b30c4401b` | All 21, including `E5B2` |
| 2026-07-24 | `3a3c248bacb6` | `eaff1050385e` | All 21, including `E5B2` |

Patching keeps the installed revision. You can restore its matching original or upgrade to a newer build. **Downgrades are blocked**, even between March and July. Stock rescue uses only the July factory SPL. An unknown image isn't evidence of an interrupted write.

**Third-party SPLs:** A MainOS or Recovery install can leave a modified SPL based on any of the three builds in place. The ROM checksums, build signature, boot header, NAND table, partition layout and erased tail must still match the supported family. This checks compatibility, not the behavior of third-party code. It never authorizes replacing or patching an unknown SPL, or writing the selector, calibration or userdata through this exception.

To apply the SDCR shortcut in the browser, pass an original SPL and the [SDCR release](https://github.com/linuxct/snowsky-disc-custom-recovery/releases/latest) `custom-spl-patch.bin` as separate files:

```js
const spl = await imageFromFile('spl', stockFile, {selector: patchFile});
const job = createFlasher({images: {spl}});
```

The 204-byte selector is shared. The host updates the CRCs for that exact build and verifies the whole result. Never flash the patch as an image.

Thanks to [@puckipedia](https://github.com/puckipedia) for the [March SPL](https://github.com/linuxct/snowsky-disc-custom-recovery/issues/9) and [@cozycircuit-design](https://github.com/cozycircuit-design) for the [July SPL](https://github.com/linuxct/ingenic-x2000-web-flasher/issues/1).

Seeing the same unknown SPL error? Please [open an issue](https://github.com/linuxct/ingenic-x2000-web-flasher/issues/new) with the error and, if you can share it, **only the original bootloader backup** from `backup/SPL/` and its `.sha256.txt`. Never upload userdata, calibration data or a full NAND dump.

## Add it to a site

Download the `ingenic-x2000-web-flasher` artifact from a [successful build](https://github.com/linuxct/ingenic-x2000-web-flasher/actions), or [build it](#build). Host `index.mjs`, the licenses and your images on your own HTTPS origin. No server API, runtime CDN or browser extension is needed.

Use the SHA-256 and exact byte length from your trusted release process. The [example publisher](example/package.mjs) generates `images.mjs` for you. To use your own UI:

```js
import {createFlasher, isSupported} from './index.mjs';
import {images} from './images.mjs';

const job = createFlasher({images: {mainos: images.mainos}});
const button = document.querySelector('button');
const status = document.querySelector('output');
button.disabled = !isSupported();
button.onclick = async () => {
  button.disabled = true;
  try {
    const result = await job.flash({
      onProgress({message, current, total}) {
        status.textContent = total ? `${message} (${current}/${total})` : message;
      },
      onReport: text => console.info(text),
    });
    status.textContent = `Verified ${result.writtenBlocks} changed blocks. Reboot requested.`;
  } catch (error) {
    button.disabled = !error.cancelled;
    status.textContent = error.verified ? 'Flash verified; reboot not confirmed.' :
      error.mayHaveWritten ? `Incomplete or uncertain. Do not retry blindly. ${error.message}` :
      `Nothing written. ${error.message}`;
  }
};
```

Show `job.targets` and the consequences **before** the click. Choosing the device starts the selected operation immediately, without a backup. Charge the Disc, power off, hold VOL− while connecting a USB data cable, then release VOL−. Connect one Disc. Use a top-level Chromium page. Windows requires WinUSB for **A108:EAEF**. Keep the tab open and cable connected until verification finishes.

You can also enter Mask ROM from SDCR’s **Reboot** menu with USB connected. Linux leaves some NAND chips unlocked. On a recognized software restart, the reader restores and verifies the chip’s documented volatile block protection before proceeding. If the flasher reports that protection is off, power down completely and use VOL− instead.

## Flash plans

`createFlasher({images, requires, afterFlash})` accepts any nonempty subset of these eight named partitions. Omitted targets are never written. The engine determines safe order, block placement, verification and retries, not the webpage.

**After verification:** `createFlasher`, `createStockRescue` and `createRecoveryInstall` accept an optional `afterFlash`:
- `'reboot'` (default): boot normally, usually MainOS. An existing boot selector can override that.
- `'poweroff'`: request shutdown. USB may keep the Disc powered. Tell the user to unplug it after verification and hold Power if the backlight stays on.
- `'maskrom'`: restart into a fresh Mask ROM USB session. Select the device again for another job.

None of these choices adds a partition or changes the OTA selector. The legacy `reboot: true` requests normal boot; `reboot: false` sends no final command and leaves the current Mask ROM session in place. Do not combine `reboot` with `afterFlash`.

`job.afterFlash` and `result.afterFlash` name the action (`null` for `reboot: false`). `result.rebootRequested` is true only for normal reboot. A request or USB disconnect does not confirm boot or shutdown. If the final command fails, `flash()` rejects with `error.verified === true`: the images passed verification.

| Image key | Disc partition | Accepted input |
| --- | --- | --- |
| `spl` | uboot | Complete 2 MiB verified factory or SDCR boot image, **not** a patch. Only block zero can change. |
| `mainKernel` | kernel | DISC Linux/MIPS uImage with header and payload CRCs |
| `mainos` | rootfs | MainOS SquashFS 4.0, LZO, up to 120 MiB |
| `recoveryKernel` | kernel2 | DISC Linux/MIPS uImage with header and payload CRCs |
| `recovery` | rootfs2 | Recovery SquashFS 4.0, LZO, up to 24 MiB |
| `ota` | ota | Complete 1 MiB selector image: `ota:kernel`, `ota:kernel2` or `ota:backup`, padded to 256 bytes with spaces then erased bytes. No other data. |
| `mac` | mac | Local 1 MiB MAC/calibration backup for **that player only**. Never ship this with a release. |
| `userdata` | userdata | Fresh UBI container replacing all internal userdata, not a tarball, raw `.ubifs` or live NAND dump |

Each entry is `{url, size, sha256}` or `{file, size, sha256}`. `file` is a local browser `File`; `url` is relative to the page or an absolute same-origin URL. No credentials or redirects. SHA-256 is lowercase hex. Large images can use `{base, chunks, size, sha256}`: `base` is a directory ending in `/`, and `chunks` lists SHA-256s of 8 MiB slices stored as `<digest>.bin` (last slice may be shorter). The whole image hash is also mandatory. `await job.verifyFiles()` checks the downloads without USB; it never replaces the checks at flash time.

Use `requires: {recovery: {size, sha256}}` if your OS depends on a specific installed Recovery, for example. It checks the unmodified byte stream before and after flashing. Both kernels and filesystems can be pinned this way. An isolated kernel or filesystem install also checks the retained counterpart. Rootfs validation reads `/linuxrc`, `/sbin/init` and `/etc/inittab` through in-image symlinks and distinguishes Recovery by `S98FIIO_recovery`.

**Identity restore** additionally requires `mac.currentSha256` of the exact current 1 MiB, and `mac.file` selected locally. A hash prevents an accidental overwrite of an unexpected state; it cannot prove which player a backup came from. Never copy a different player's calibration. An all-partition recovery therefore needs the owner's private backup alongside the seven other images. No wildcard, raw address or blanket erase exists.

**Userdata** uses `ubinize -m 2048 -p 128KiB` with one dynamic volume 0 named `userdata` or `user_data`, and a fresh UBIFS image (`mkfs.ubifs -m 2048 -e 126976 -c 620 -F`). Use `vol_flags=autoresize` for a compact image. The writer accounts for bad blocks and UBI reserves, carries physical erase counts forward, clears stale volume data beyond the new image and verifies the projected NAND stream. This replaces internal settings and any firmware stored there.

## Build

Use Node.js 22.12+, GNU Make, curl, a little-endian MIPS GCC/binutils cross toolchain, `squashfs-tools`, `mtd-utils` and Python with Unicorn 2.1.4. The [workflow](.github/workflows/build.yml) uses a pinned toolchain. `CROSS` defaults to `mipsel-linux-gnu-`.

```sh
npm ci --ignore-scripts
npm run build
npm test
npm run site -- public mainos=./rootfs.squashfs
```

The last command generates a standalone website in a new directory. Pass multiple `key=path` arguments to publish a combination, e.g. `recovery=./recovery-rootfs.squashfs recoveryKernel=./recovery-kernel.bin`. Private MAC files are never packaged. Test over localhost before deploying.

`npm run build -- --factory verified-profiles.json` builds a **stock-only** module for rescue distributors. Supply an array with all five `{size, sha256}` descriptors per release (`spl`, `mainKernel`, `mainos`, `recoveryKernel`, `recovery`) from a verified OTA pipeline. `createStockRescue({images, includeMainOS: false, includeSPL: false})` restores only Recovery. Set `includeMainOS: true` to also restore MainOS. Omitting `includeSPL` selects the factory bootloader. If that replacement is unsafe, the job stops before the first erase instead of changing the selection.

Add `nandIds: {recovery: [...], mainos: [...]}` to each **build** profile to restrict each pair to the numeric NAND IDs verified against its kernel. A Recovery installer profile uses only `nandIds.recovery`. These lists can narrow the built-in USB driver allowlist, not expand it. They come from the distributor’s build, not the page. See [SDCR’s publisher](https://github.com/linuxct/snowsky-disc-custom-recovery/blob/main/web_rescue.py).

`npm run build -- --recovery verified-profiles.json` builds a **Recovery-only** installer. Each array entry pins `recovery` and `recoveryKernel` by `{size, sha256}`, the same two identities under `stock` for backups, and the reviewed 204-byte `selector` in base64. Only the Recovery writers and the custom SPL writer are included. `createRecoveryInstall({images, includeSPL})` accepts only that pair. The browser derives the optional custom SPL from the verified factory image read over USB. `flash({onBackup})` awaits durable storage of recognized originals before the first erase; reject the callback to abort. It receives `{recovery, recoveryKernel, spl}` entries as `{bytes, sha256}`, omitting non-stock and unselected files.

## Safety limits

- Supports the [21 reviewed 256 MiB NAND profiles](device/nand_profiles.h) with a [compatible SPL](#spl-compatibility). Unknown chips are refused. No configuration can supply alternate drivers, override the layout or disable readback.
- All selected images are staged privately and verified before bootstrapping. The flasher pre-reads all required blocks before erasing. It skips confirmed first-page bad markers separately per stream, requires consistent corrected reads, and stops on uncorrectable source data, unstable markers, a changed map or insufficient space. It never relocates SPL, OTA or calibration.
- Dedicated RAM programs recheck the chip, selector, boot identity, hashes and target boundaries. Only confirmed erase/program/verification failures on the just-written stream block permit up to three whole-block attempts. No replay on USB loss. Every changed block gets immediate readback, followed by a separate complete comparison and SHA-256 verification. A torn known SPL also requires a complete matching stock kernel. The OTA selector is preserved unless explicitly selected.
- Experimental. A verified transfer is **not** a boot test. There is no atomic rollback. Power loss, hardware faults or incompatible firmware can leave a player unbootable. An unknown layout, damaged identity, or unreadable required page may make recovery impossible with this tool. Host the installer and pinned release metadata on a trusted origin: a site that can replace the JavaScript can replace its checks.

Derived from [SDCR](https://github.com/linuxct/snowsky-disc-custom-recovery/tree/01abf6f78fc13a878989f6d14af6d4a6898c495b). Thanks to Oleg Antonyan for [discfw's NAND work and safety guidance](https://github.com/olegantonyan/discfw/blob/master/docs/HARDWARE.md#flash), and to [diskOS](https://github.com/b0hemia/diskos) for the DDR stage. [AGPL-3.0](LICENSE); the RAM code uses GPL-3.0-or-later. Distribute corresponding source and included third-party notices. No FiiO firmware is included.
