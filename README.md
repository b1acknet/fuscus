[Download](https://github.com/b1acknet/fuscus/releases/tag/pre)

[**EN**] [[RU](README_ru.md)]

# Fuscus for Linux

Zeroing, USB reset and GPT type changes require Start and confirmation.

Run the AppImage directly without FUSE. Ctrl+Alt+G creates a new GPT image (IMG, VHD or VHDX). Experimental ReFS formatting requires a trusted x64 WinPE image with ReFS support.

[Fuscus](https://b1ack.net) is a Linux fork of [Rufus](https://github.com/pbatard/rufus). The Qt 6 interface uses the original 38 translation catalogs.

**Back up the USB drive before writing.** Unmount its partitions, select an image stored on another disk, and check the target model, size and device path before confirming. Wait for verification to finish before unplugging the drive.

## Contributors

- **B1ackOS** — Linux port developer and maintainer.
- **ChatGPT** — AI assistance with the Linux port’s logic.
- **DeepSeek** — AI assistance with testing.

### How I used AI

Yes, I used AI on this project, and I’m not ashamed of it. Porting Rufus to Linux turned out to be much harder than I expected.

ChatGPT Astra 6.3 and I split the work on the Linux port’s logic roughly 50/50. I used DeepSeek 4.1 for testing.

Much respect to [Pete Batard](https://github.com/pbatard), the original author of [Rufus](https://github.com/pbatard/rufus). Working on this port gave me a real appreciation for how much work goes into such a small utility.

[Remaining work and testing](TODO.md#en)

## Build and install

Run these commands from the project root. The build writes the package to the parent directory.
The wrapper creates the application and its debug symbols (fuscus-dbgsym) for the current Debian architecture (amd64, arm64 or i386), as reported by `dpkg --print-architecture`.

Install `qt6-webengine-dev` on amd64 and arm64 before building the Debian package.

```sh
sudo apt install build-essential dpkg-dev debhelper pkgconf qt6-base-dev libarchive-dev libssl-dev libfwnt-dev linux-libc-dev
./dpkg-build --no-sign
sudo apt install ../fuscus_4.17+b1ack_$(dpkg --print-architecture).deb
fuscus
```

Run the Qt 6 interface as a regular user. A graphical polkit agent handles authorization for the disk writer.

Choose DD for hybrid images, ISO (UEFI) for optical media with EFI boot files, or Windows installation for split WIM and UEFI:NTFS. Formatting supports GPT, MBR, FAT16/32, NTFS, exFAT and ext2/3/4. Other modes include FreeDOS, UEFI Shell, Debian Live persistence and IMG/VHD/VHDX backup. Windows To Go is experimental and requires QEMU and OVMF.

Maintainer — B1ackOS <support@b1ack.net> · [GPL v3 or later](LICENSE)

For supported Debian Live images, move the persistence slider above zero to enable size entry. Only units that preserve the exact size are selectable.

Alt+E enables experimental BIOS and UEFI boot for Windows on MBR. The selection menu accepts direct HTTPS links to ISO and EFI files with an optional SHA-256 checksum. ISO files are extracted directly to the confirmed USB volume in supported modes. Windows To Go uses x64, x86 or ARM64 WinPE inside QEMU and supports GPT/UEFI or dual-boot MBR with compatible Windows media. The fixed window height follows the expanded sections. Direct writes include GPT/NTFS on 4Kn and extracted Live media. FFU backups default to unsigned, with optional PKCS#12 signing and GPT optimization via WinPE DISM. Experimental 4Kn BIOS boot with GRUB 2 and bundled Syslinux was exercised in QEMU with emulated EDD reads.

Use `fuscus --windows-cli 11-x64 --list-editions` to query the official Windows download catalog from a terminal. Use `fuscus --windows-cli 11-x64 --show-release` to check the current release. Install the GUI and writer from the same build so they agree on USB identity and geometry.

<p align="center">
  <img src="screenshot.png" alt="Fuscus screenshot">
</p>
