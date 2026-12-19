#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Run from the source root with a readable x86_64 bzImage as argument.
set -euo pipefail
kernel=$(realpath "$1")
[[ -f $kernel && -x ./fuscus-syslinux ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
export TMPDIR="$work"
g++ -std=c++17 -D_FILE_OFFSET_BITS=64 src/linux/bios-test.cpp $(pkg-config --cflags --libs Qt6Core) -larchive -lcrypto -lfwnt -o "$work/generate"
as --32 -o "$work/edd.o" src/linux/edd-test.S
ld -m elf_i386 -Ttext 0 --oformat binary -o "$work/edd.img" "$work/edd.o"
"$work/generate" "$work"
cd "$work"
truncate -s 1440K edd.img
gcc -static -s -x c - -o init <<'C'
#include <unistd.h>
#include <sys/reboot.h>
int main(void) {
    const char msg[]="FUSCUS-INIT-OK\n";
    if (write(1,msg,sizeof msg-1)!=sizeof msg-1) return 1;
    return reboot(RB_POWER_OFF);
}
C
echo init | cpio -o -H newc >initrd
printf 'linux /vmlinuz console=ttyS0\ninitrd /initrd\nboot\n' >grub.cfg
printf 'DEFAULT test\nLABEL test\n LINUX /vmlinuz\n INITRD /initrd\n APPEND console=ttyS0\n' >syslinux.cfg
for dir in *-512 *-4096; do
    volume="$dir/disk.img@@1048576"
    mcopy -i "$volume" "$kernel" ::/vmlinuz
    mcopy -i "$volume" initrd ::/
    if [[ $dir == grub-* ]]; then
        mmd -i "$volume" ::/boot ::/boot/grub
        mcopy -i "$volume" grub.cfg ::/boot/grub
    else
        mcopy -i "$volume" syslinux.cfg ::/
    fi
    boot=(-boot c)
    if [[ $dir == *-4096 ]]; then
        boot=(-boot a -drive file=edd.img,if=floppy,format=raw,snapshot=on)
    fi
    timeout 60 qemu-system-x86_64 -no-reboot -accel tcg -cpu max -m 384 -nic none -display none \
        -serial "file:$dir/serial" "${boot[@]}" -drive "file=$dir/disk.img,format=raw,snapshot=on"
    grep -q FUSCUS-INIT-OK "$dir/serial"
    echo "$dir OK"
done
