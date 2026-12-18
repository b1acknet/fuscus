// SPDX-License-Identifier: GPL-3.0-or-later
// Linux descriptor-based adaptation of ../format_fat32.c (Rufus).
#pragma once
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <sys/random.h>

static inline void fatField(unsigned char *dst,uint32_t value,unsigned width)
{
    while (width--) { *dst++=(unsigned char)value; value>>=8; }
}

static inline int largeFat32(int fd,uint64_t sectors,uint64_t hidden,unsigned unit,
    unsigned cluster,const char *label,int (*stop)(void))
{
    if ((unit!=512 && unit!=4096) || sectors<65525 || sectors>UINT32_MAX ||
        hidden>UINT32_MAX || strlen(label)>11 || !*label) return 0;
    if (!cluster) {
        cluster=32768;
        while (cluster>unit && sectors/(cluster/unit)<70000) cluster/=2;
    }
    if (cluster<unit || cluster>65536 || (cluster&(cluster-1))) return 0;
    const unsigned spc=cluster/unit,align=1048576/unit;
    uint64_t fat=(sectors-32+2*spc)/(cluster/4+2)+1;
    uint64_t data=((32+2*fat+align-1)/align)*align;
    if (data>=sectors) return 0;
    uint64_t count=(sectors-data)/spc,reserved=data-2*fat;
    if (count<65525 || count>0xfffffee || (count+2)*4>fat*unit) return 0;

    unsigned char b[4096]={0};
    memcpy(b,"\xeb\x58\x90MSWIN4.1",11);
    fatField(b+11,unit,2); b[13]=spc; fatField(b+14,reserved,2);
    b[16]=2; b[21]=0xf8; b[24]=63; b[26]=255;
    fatField(b+28,hidden,4); fatField(b+32,sectors,4); fatField(b+36,fat,4);
    b[44]=2; b[48]=1; b[50]=6; b[64]=0x80; b[66]=0x29;
    if (getrandom(b+67,4,0)!=4) return 0;
    memset(b+71,' ',11); memcpy(b+71,label,strlen(label));
    memcpy(b+82,"FAT32   ",8);
    b[90]=0xcd; b[91]=0x18; // BIOS fallback until a loader is installed
    b[510]=b[unit-2]=0x55; b[511]=b[unit-1]=0xaa;
    static const unsigned char empty[65536]={0};
    uint64_t end=(data+spc)*unit;
    for (uint64_t at=0;at<end;at+=sizeof empty) {
        size_t n=end-at<sizeof empty?end-at:sizeof empty;
        if (stop() || pwrite(fd,empty,n,at)!=(ssize_t)n) return 0;
    }
    unsigned char entry[32]={0};
    memcpy(entry,b+71,11); entry[11]=8;
    if (pwrite(fd,entry,32,data*unit)!=32 ||
        pwrite(fd,b,unit,6*unit)!=unit || pwrite(fd,b,unit,0)!=unit) return 0;
    memset(b,0,unit);
    memcpy(b,"RRaA",4); memcpy(b+484,"rrAa",4);
    fatField(b+488,count-1,4); b[492]=3; b[510]=0x55; b[511]=0xaa;
    if (pwrite(fd,b,unit,unit)!=unit || pwrite(fd,b,unit,7*unit)!=unit) return 0;
    memset(b,0,unit);
    fatField(b,0xffffff8,4); fatField(b+4,0xfffffff,4); fatField(b+8,0xfffffff,4);
    return pwrite(fd,b,unit,reserved*unit)==unit &&
        pwrite(fd,b,unit,(reserved+fat)*unit)==unit && !fsync(fd);
}
