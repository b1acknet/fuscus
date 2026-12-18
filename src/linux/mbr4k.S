# SPDX-License-Identifier: GPL-3.0-or-later
# Real-mode EDD bootstrap for 4096-byte logical sectors. Assemble with
# as --32 -o mbr.o mbr4k.S && ld -m elf_i386 -Ttext 0x600 --oformat binary -o mbr.bin mbr.o
.code16
.global _start
_start:
    cli
    xorw %ax,%ax
    movw %ax,%ss
    movw $0x7c00,%sp
    movw %ax,%ds
    movw %ax,%es
    cld
    movw %sp,%si
    movw $0x600,%di
    movw $256,%cx
    rep movsw
    ljmp $0,$relocated
relocated:
    sti
    movb %dl,drive
    movw $0x55aa,%bx
    movb $0x41,%ah
    int $0x13
    jc error
    cmpw $0xaa55,%bx
    jne error
    testb $1,%cl
    jz error
    movw $0x900,%si
    movw $30,(%si)
    movb drive,%dl
    movb $0x48,%ah
    int $0x13
    jc error
    cmpw $4096,0x918
    jne error
    # Reserve an aligned area below the EBDA for the read-only adapter.
    movw 0x413,%ax
    cmpw $544,%ax
    jb error
    subw $8,%ax
    andw $0xfffc,%ax
    movw %ax,0x413
    shlw $6,%ax
    movw %ax,adapter+2
    movw %ax,segment
    call read
    movw $0x7c0,segment
    incl lba
    cmpw $0,blocks
    jne core
    # Active partition PBR. Preserve the relocated entry for DS:SI.
    movw $0x7be,%si
    movw $4,%cx
scan:
    cmpb $0x80,(%si)
    je found
    addw $16,%si
    loop scan
    jmp error
found:
    movl 8(%si),%eax
    testl %eax,%eax
    jz error
    movl %eax,lba
    pushw %si
    call read
    popw %si
    cmpw $0xaa55,0x7dfe
    jne error
    movb drive,%dl
    movb $1,%al
    lcall *adapter
    ljmp $0,$0x7c00
core:
    # Load the complete GRUB core at 0800:0000. Skip diskboot.img,
    # whose block list and next-stage reads use 512-byte sectors.
    movw $0x800,segment
again:
    call read
    incl lba
    addw $0x100,segment
    decw blocks
    jnz again
    movb drive,%dl
    xorb %al,%al
    lcall *adapter
    ljmp $0,$0x8200
read:
    movw $1,dap+2
    movw $dap,%si
    movb drive,%dl
    movb $0x42,%ah
    int $0x13
    jc error
    ret
error:
    movw $msg,%si
print:
    lodsb
    testb %al,%al
    jz stop
    movw $7,%bx
    movb $0xe,%ah
    int $0x10
    jmp print
stop:
    int $0x18
    jmp stop
msg: .asciz "4Kn BIOS read failed"
drive: .byte 0
adapter: .long 0
.balign 4
dap: .word 16,1,0
segment: .word 0x7c0
lba: .quad 1
.org 436
blocks: .word 0
.word 0
