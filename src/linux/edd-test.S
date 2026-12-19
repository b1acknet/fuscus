# SPDX-License-Identifier: GPL-3.0-or-later
# QEMU-only floppy. Present a 512 MiB file as 131072 EDD sectors.
.code16
.global _start
_start:
 xor %ax,%ax
 mov %ax,%ds
 mov $0x9000,%ax
 mov %ax,%es
 mov $0x7c00,%si
 xor %di,%di
 mov $256,%cx
 cld
 rep movsw
 ljmp $0x9000,$init
init:
 movl 0x4c,%eax
 movl %eax,%cs:old
 cli
 movw $hook,0x4c
 movw $0x9000,0x4e
 movw $576,0x413
 sti
 mov $0x80,%dl
 push %cs
 pop %ds
 mov $dap,%si
 mov $0x42,%ah
 int $0x13
 xor %ax,%ax
 mov %ax,%ds
 mov %ax,%es
 ljmp $0,$0x7c00
hook:
 cmp $0x80,%dl
 jne pass
 cmp $0x48,%ah
 je size
 cmp $0x42,%ah
 je read
pass:
 ljmp *%cs:old
size:
 pushf
 lcall *%cs:old
 jc fail
 movw $4096,24(%si)
 shrl $3,16(%si)
 jmp ok
read:
 pushw 2(%si)
 pushl 8(%si)
 shlw $3,2(%si)
 shll $3,8(%si)
 pushf
 lcall *%cs:old
 popl 8(%si)
 popw 2(%si)
 jc fail
ok:
 clc
 lret $2
fail:
 stc
 lret $2
old: .long 0
dap: .word 16,1,0x7c00,0
 .quad 0
.org 510
.word 0xaa55
