# <img src="res/icons/64x64/rufus.png" width="40" align="middle" alt=""> Fuscus for Linux

**[Download](https://github.com/b1acknet/fuscus/releases/tag/v4.17-b1ack-2026.12.19.1)** &nbsp;·&nbsp; [Write a USB drive](#write-a-usb-drive) &nbsp;·&nbsp; [Build](#build-from-source) &nbsp;·&nbsp; [Roadmap](TODO.md#en) &nbsp;·&nbsp; [Русский](README_ru.md)

<img align="right" width="36%" src="screenshot.png" alt="Fuscus showing boot selection and formatting options">

**Fuscus** is a Linux port of [Rufus](https://github.com/pbatard/rufus). It creates bootable USB drives for Windows and Linux, formats drives, and backs them up to disk images. The Qt 6 interface is available in 38 languages.

## Download Fuscus

[**4.17+b1ack+2026.12.19.1**](https://github.com/b1acknet/fuscus/releases/tag/v4.17-b1ack-2026.12.19.1) is a pre-release. Choose the architecture of the computer that will run Fuscus.

| Architecture | Portable | Debian |
| :--- | :---: | :---: |
| **amd64** · 64-bit Intel and AMD | [AppImage](https://github.com/b1acknet/fuscus/releases/download/v4.17-b1ack-2026.12.19.1/Fuscus-amd64.AppImage) | [DEB](https://github.com/b1acknet/fuscus/releases/download/v4.17-b1ack-2026.12.19.1/fuscus_4.17%2Bb1ack%2B2026.12.19.1_amd64.deb) |
| **arm64** · 64-bit ARM | [AppImage](https://github.com/b1acknet/fuscus/releases/download/v4.17-b1ack-2026.12.19.1/Fuscus-arm64.AppImage) | [DEB](https://github.com/b1acknet/fuscus/releases/download/v4.17-b1ack-2026.12.19.1/fuscus_4.17%2Bb1ack%2B2026.12.19.1_arm64.deb) |
| **i386** · 32-bit x86 | [AppImage](https://github.com/b1acknet/fuscus/releases/download/v4.17-b1ack-2026.12.19.1/Fuscus-i386.AppImage) | [DEB](https://github.com/b1acknet/fuscus/releases/download/v4.17-b1ack-2026.12.19.1/fuscus_4.17%2Bb1ack%2B2026.12.19.1_i386.deb) |

When a percentage is available, Fuscus shows progress on the taskbar in KDE Plasma and Cinnamon (X11), even while minimized. For Plasma, install the DEB or register fuscus.desktop with your desktop environment.

On Debian, run `dpkg --print-architecture` to check your architecture.

**AppImage** runs without FUSE. Open a terminal in the download folder. This example uses amd64.

```sh
chmod +x Fuscus-amd64.AppImage
./Fuscus-amd64.AppImage
```

Install the **DEB package** with APT from the folder containing the downloaded file.

```sh
sudo apt install "./fuscus_4.17+b1ack+2026.12.19.1_$(dpkg --print-architecture).deb"
fuscus
```

Run Fuscus as a regular user. Disk writes require `pkexec` and a graphical polkit agent, which prompts you for authorization when needed.

## Write a USB drive

> [!WARNING]
> **Writing erases all data on the selected drive.** Back up your files to another disk and keep the source image there too.

1. Connect the USB drive, close any files open on it, and unmount its partitions.
2. Choose the drive under **Device**. Drop the image onto the Fuscus window or launcher or open it with **SELECT**.
3. Review the settings. For a Windows installer, choose **Standard Windows installation**.
4. Click **START**. Check the model, capacity, and device path in the confirmation dialog. Confirm only if all three match your drive.
5. If prompted to choose between **ISO** and **DD**, [compare the modes](#iso-or-dd). Wait for writing and verification to finish, then safely eject the drive.

### ISO or DD

For hybrid images, Fuscus may offer two modes. Start with **ISO** unless the distribution recommends a different method.

| Mode | What goes on the drive |
| :--- | :--- |
| **ISO** | Fuscus extracts the files to a new partition. You can browse them in your file manager. |
| **DD** | Fuscus copies the image block by block, including its partition layout, and verifies the write with SHA-256. Try this if the drive fails to boot in ISO mode. |

### Other tasks

- **Keep files between live sessions.** With a compatible Debian Live or Ubuntu Casper image, move the persistence slider above zero and set the partition size. At zero, changes are lost on reboot.
- **Format a drive.** Under **Boot selection**, choose **Non bootable**. Choose GPT or MBR and a file system such as FAT16, FAT32, NTFS, exFAT, or UDF. Open the advanced format options for ext2/3/4.
- **Back up a drive.** Click the save icon beside the device and choose a new IMG, VHD, VHDX, or FFU file on another disk.

<details>
<summary><strong>Image downloads and the Windows catalog</strong></summary>

Use the menu next to **SELECT** to switch to **DOWNLOAD**. Choose Windows or UEFI Shell, or paste a direct HTTPS link to an ISO. For EFI links, select UEFI Shell. To verify the download, enter the publisher’s SHA-256 checksum.

These commands query Microsoft for the current Windows 11 x64 release and available editions without downloading the ISO.

```sh
fuscus --windows-cli 11-x64 --show-release
fuscus --windows-cli 11-x64 --list-editions
```

</details>

<details>
<summary><strong>Bootloaders, Windows images, and FFU backups</strong></summary>

- Choose FreeDOS under **Boot selection**. Expand the advanced drive properties to see Syslinux, GRUB, and UEFI:NTFS.
- For Windows installers, Fuscus can split a large `install.wim` into smaller files for FAT32 or use UEFI:NTFS to boot from NTFS.
- FFU backups are unsigned by default. You can opt into PKCS#12 signing or GPT optimization with DISM in WinPE.

</details>

<details>
<summary><strong>Keyboard shortcuts and drive maintenance</strong></summary>

| Shortcut | Action |
| :--- | :--- |
| Ctrl+L, Ctrl+A in the log | Open or close the log, select all log text |
| Ctrl+P | Save the log on exit |
| Ctrl + SELECT button | Add a ZIP to an extracted ISO. Press again to remove the archive |
| Alt | During copying, cycle through percentage, average speed and estimated time remaining when available |
| Alt+plus, Alt+minus | Raise or lower the writer process priority |
| Alt+comma | Toggle an additional advisory disk lock with `flock` |
| Alt+A, Alt+E | Rufus MBR for Windows, dual BIOS and UEFI boot for Windows on MBR |
| Alt+B, Alt+F | Capacity checks during bad block tests, USB HDD detection |
| Alt+C, Alt+P | Reset USB without cycling power, switch GPT partition type between ESP and Basic Data |
| Alt+D, Alt+R | Clear cached boot files or reset settings after confirmation |
| Alt+G, Alt+W, Ctrl+Alt+F | Show or hide virtual disks, VMware disks and non-USB removable devices in the device list. Read only |
| Alt+H, Alt+I | SHA-512 calculation, ISO recognition |
| Alt+J, Alt+K, Alt+T | Joliet, Rock Ridge and file timestamp preservation during streamed ISO9660 extraction |
| Alt+L, Alt+M | Large FAT32 on small drives, ignore the hybrid image boot marker |
| Alt+N, Alt+Q | NTFS compression and indexing |
| Alt+O | Save an optical disc as an ISO |
| Alt+S, Alt+V | Preliminary ISO size check, stage a temporary image before authorization |
| Alt+U, Alt+period | Size units, USB diagnostics in the log |
| Alt+X | Open the desktop’s removable media settings |
| Alt+Y, Ctrl+Alt+Y | Look up a stable Fuscus release on GitHub or include prereleases |
| Alt+Z, Ctrl+Alt+Z | Zero with verification or skip blocks that are already zero |
| Ctrl+Alt+D, Ctrl+Alt+E | Dark theme, expert mode |
| Ctrl+Alt+G | Create a GPT virtual disk in IMG, VHD, or VHDX format |

Dropping files selects the first local file. An additional ZIP requires ISO extraction mode. Its files must have new names. Windows and UEFI images with a ZIP need space on disk for a temporary image.

Zeroing, USB reset and partition type changes require **START** and confirmation. Desktop shortcuts may intercept some combinations.

On Linux, Alt+C uses `USBDEVFS_RESET` for a USB device with one interface and one disk. Alt+V stages an image on disk using Linux tools before authorization. Alt+R resets Fuscus settings through Qt. The additional [flock lock](https://systemd.io/BLOCK_DEVICE_LOCKING/) is off by default and lasts while the writer holds the original disk descriptor. Exclusive opening with `O_EXCL` remains in effect.

Alt+X opens the KDE Plasma automounter, GNOME Applications or the Xfce or Cinnamon removable media settings. Fuscus leaves system settings unchanged. Alt+Y and Ctrl+Alt+Y request up to 20 releases through the [GitHub API](https://docs.github.com/en/rest/releases/releases). Opening a release page requires confirmation. Updates are never installed automatically.

</details>

## Known limitations

- **Windows To Go** is experimental. It requires compatible Windows media with WinPE and QEMU. UEFI boot also needs OVMF or AAVMF firmware for the target architecture.
- **ReFS** requires a trusted x64 WinPE image with ReFS support. Formatting can finish without creating a valid file system.
- **Secure Boot.** Fuscus 4.17+b1ack+2026.12.19 successfully booted the B1ackOS amd64 installer twice from a virtual GPT/FAT32 USB drive with Secure Boot enabled in OVMF. When you select an ISO, Fuscus checks EFI loaders and logs certificate diagnostics (Ctrl+L). Certificate expiry, revocation and booting on a particular firmware are separate checks. See [test results](TODO.md#en).
- **BIOS on 4Kn drives.** GRUB 2 and Syslinux boot tests ran in QEMU. Testing on physical drives with 4096-byte logical sectors is still pending.

[Open tasks and test plan](TODO.md#en) · [Report a bug](https://github.com/b1acknet/fuscus/issues)

## Build from source

On Debian amd64, arm64, or i386, run these commands from the repository root.

```sh
sudo apt install build-essential dpkg-dev debhelper pkgconf \
  qt6-base-dev qt6-base-dev-tools libxcb1-dev libarchive-dev libssl-dev libfwnt-dev linux-libc-dev
case "$(dpkg --print-architecture)" in
  amd64|arm64) sudo apt install qt6-webengine-dev ;;
esac
./dpkg-build --no-sign
sudo apt install "../fuscus_$(dpkg-parsechangelog -SVersion)_$(dpkg --print-architecture).deb"
fuscus
```

The build produces `fuscus` and `fuscus-dbgsym` packages in the parent directory. Keep the interface and disk writer from the same build so they agree on device identity and geometry.

## Credits and license

**[B1ackOS](mailto:support@b1ack.net)** develops and maintains the Linux port. Thanks to [Pete Batard](https://github.com/pbatard) and the [Rufus contributors](https://github.com/pbatard/rufus) for the original application.

<details>
<summary><strong>A note from the maintainer on AI assistance</strong></summary>

Porting Rufus to Linux was harder than I expected. ChatGPT Astra 6.3 and I each wrote roughly half of the port’s logic. I used DeepSeek 4.1 for testing.

Working on the port gave me a new appreciation for how much work Pete Batard put into such a small utility.

</details>

[GNU GPL v3 or later](LICENSE) · [Third-party credits and licenses](debian/copyright) · [Project website](https://b1ack.net)
