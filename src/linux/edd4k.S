# SPDX-License-Identifier: GPL-3.0-or-later
# Read-only EDD sector translation for legacy loaders. Linked at offset 0,
# loaded at runtime below conventional memory. Leave the physical BPB intact.
.code16
.global _start
_start:
    pushal
    movb %dl,%cs:drive
    movl 0x4c,%eax
    movl %eax,%cs:previous
    cli
    movw $hook,0x4c
    movw %cs,0x4e
    sti
    popal
    testb %al,%al
    jz ready
    movl 8(%si),%eax
    movl %eax,%cs:partition
    shll $3,8(%si)
    shll $3,12(%si)
    pushw %di
    movw $0x7c00,%di
    call bpb
    popw %di
ready:
    lret
bpb:
    movw $512,11(%di)
    shlb $3,13(%di)
    shlw $3,14(%di)
    shll $3,28(%di)
    cmpw $0,19(%di)
    je big
    movzwl 19(%di),%eax
    movw $0,19(%di)
    movl %eax,32(%di)
big:
    shll $3,32(%di)
    cmpw $0,22(%di)
    je fat32
    shlw $3,22(%di)
    ret
fat32:
    shll $3,36(%di)
    shlw $3,48(%di)
    shlw $3,50(%di)
    ret
hook:
    cmpb %cs:drive,%dl
    jne pass
    cmpb $0x48,%ah
    je params
    cmpb $0x42,%ah
    je read
    cmpb $0x43,%ah
    je fail
    cmpb $3,%ah
    je fail
pass:
    ljmp *%cs:previous
params:
    pushf
    lcall *%cs:previous
    jc fail
    movw $512,24(%si)
    pushl %eax
    movl 16(%si),%eax
    shldl $3,%eax,20(%si)
    shll $3,16(%si)
    popl %eax
    clc
    lret $2
read:
    cmpb $16,(%si)
    jb fail
    cmpw $0,2(%si)
    je fail
    cmpw $127,2(%si)
    ja fail
    cmpl $0,12(%si)
    jne fail
    pushal
    pushw %es
    pushw %ds
    movw 2(%si),%cx
    les 4(%si),%di
    movl 8(%si),%ebx
    pushw %cs
    popw %ds
    cld
next:
    movl %ebx,%eax
    shrl $3,%eax
    cmpl lba,%eax
    je cached
    movl %eax,lba
    movw %cs,dap+6
    movw $1,dap+2
    movw $dap,%si
    movb drive,%dl
    movb $0x42,%ah
    pushal
    pushw %es
    pushf
    lcall *previous
    popw %es
    popal
    jc bad
    movl lba,%eax
    cmpl partition,%eax
    jne checkmbr
    pushw %di
    movw $4096,%di
    call bpb
    popw %di
    jmp cached
checkmbr:
    testl %eax,%eax
    jnz cached
    # Only this copy of the MBR is exposed to the legacy loader.
    movw $454+4096,%si
    pushw %cx
    movw $4,%cx
scale:
    shll $3,(%si)
    shll $3,4(%si)
    addw $16,%si
    loop scale
    popw %cx
cached:
    movw %bx,%si
    andw $7,%si
    shlw $9,%si
    addw $4096,%si
    pushw %cx
    movw $256,%cx
    rep movsw
    popw %cx
    incl %ebx
    decw %cx
    jnz next
    popw %ds
    popw %es
    popal
    xorb %ah,%ah
    lret $2
bad:
    movl $-1,lba
    popw %ds
    popw %es
    popal
fail:
    movb $1,%ah
    stc
    lret $2
drive: .byte 0
previous: .long 0
partition: .long -1
.balign 4
dap: .word 16,1,4096,0
lba: .long -1,0
