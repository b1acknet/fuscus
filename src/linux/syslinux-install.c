// SPDX-License-Identifier: GPL-3.0-or-later
// FAT and NTFS branches of InstallSyslinux (src/syslinux.c), © Pete Batard and contributors.
// Runs unprivileged. Direct mode receives a checked partition descriptor.
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include "../syslinux/libinstaller/syslinux.h"
#include "../syslinux/libinstaller/syslxfs.h"
#include "../syslinux/libfat/libfat.h"

uint32_t LIBFAT_SECTOR_SHIFT=9, LIBFAT_SECTOR_SIZE=512, LIBFAT_SECTOR_MASK=511;
uint32_t SECTOR_SHIFT=9, SECTOR_SIZE=512;
uint8_t *syslinux_ldlinux_buf[2];
uint32_t syslinux_ldlinux_len[2];

void uprintf(const char *format, ...)
{
    va_list args;
    va_start(args,format);
    vfprintf(stderr,format,args);
    va_end(args);
}

static int read_sector(intptr_t fd,void *buf,size_t size,libfat_sector_t sector)
{
    return pread(fd,buf,size,sector*LIBFAT_SECTOR_SIZE);
}

int main(int argc,char **argv)
{
    if (argc!=4 && argc!=5) return 1;
    unsigned char image[128*1024]={0}, bss[512], boot[4096];
    struct stat st;
    int direct=!strcmp(argv[1],"--partition-fd");
    int fd=direct?3:open(argv[1],O_RDWR|O_NOFOLLOW);
    uint64_t capacity;
    int sys=open(argv[2],O_RDONLY), bs=open(argv[3],O_RDONLY);
    if (fd<0 || sys<0 || bs<0 || fstat(fd,&st) || (direct ? (argc!=4 || !S_ISBLK(st.st_mode) || ioctl(fd,BLKGETSIZE64,&capacity))
                : !S_ISREG(st.st_mode)) ||
        pread(fd,boot,512,0)!=512 || read(bs,bss,512)!=512) return 2;
    if (!direct) capacity=st.st_size;
    unsigned unit=boot[11]+256u*boot[12],logical=0;
    if ((unit!=512 && unit!=4096) || capacity%unit ||
        (direct && (ioctl(fd,BLKSSZGET,&logical) || logical!=unit)) ||
        pread(fd,boot,unit,0)!=unit || !boot[13] || (boot[13]&(boot[13]-1))) return 2;
    SECTOR_SIZE=LIBFAT_SECTOR_SIZE=unit;
    SECTOR_SHIFT=LIBFAT_SECTOR_SHIFT=unit==4096?12:9;
    LIBFAT_SECTOR_MASK=unit-1;
    ssize_t size=read(sys,image,sizeof image);
    if (size<512 || (size_t)size>sizeof image-3*unit) return 3;
    int type;
    if (syslinux_check_bootsect(boot,&type) || type!=(argc==4?VFAT:NTFS)) return 4;
    boot_image=image;
    boot_image_len=size;
    boot_sector=bss;
    boot_sector_len=512;
    syslinux_reset_adv(syslinux_adv);
    // syslinux_patch consumes two distinct sector addresses for the ADVs.
    const unsigned data=(size+unit-1)/unit;
    for (unsigned i=0;i<2;i++)
        memcpy(image+(data+i)*unit,syslinux_adv+i*ADV_SIZE,ADV_SIZE);
    sector_t sectors[sizeof image/512];
    int count=data+2;
    if (type==NTFS) {
        // NtfsSectLcnToLba equivalent, using ntfscluster on the temporary volume.
        FILE *map=fopen(argv[4],"r");
        if (!map || !boot[13]) return 5;
        char line[256];
        int n=0;
        while (n<count && fgets(line,sizeof line,map)) {
            unsigned long long vcn,lcn,length;
            if (sscanf(line,"%llu %llu %llu",&vcn,&lcn,&length)!=3) continue;
            if (vcn!=(unsigned)n/boot[13] || !lcn || !length ||
                lcn+length<lcn || lcn+length>capacity/unit/boot[13]) return 6;
            for (uint64_t i=0;i<length*boot[13] && n<count;i++)
                sectors[n++]=lcn*boot[13]+i;
        }
        fclose(map);
        if (n!=count) return 7;
    } else {
        struct libfat_filesystem *fs=libfat_open(read_sector,fd);
        if (!fs) return 5;
        int cluster=libfat_searchdir(fs,0,"LDLINUX SYS",NULL);
        if (cluster<2) return 6;
        libfat_sector_t s=libfat_clustertosector(fs,cluster);
        for (int i=0;i<count;i++) {
            if (!s || s>=capacity/unit) return 7;
            sectors[i]=s;
            s=libfat_nextsector(fs,s);
        }
        libfat_close(fs);
    }
    for (int i=0;i<count;i++) {
        if (!sectors[i] || sectors[i]>=capacity/unit) return 7;
        for (int j=0;j<i;j++) if (sectors[j]==sectors[i]) return 7;
        unsigned char check[4096];
        if (pread(fd,check,unit,sectors[i]*unit)!=unit ||
            (i<(int)data && memcmp(check,image+i*unit,unit))) return 7;
    }
    // libfat walked real 4Kn sectors. The BIOS adapter exposes 512-byte
    // slices to the bundled ldlinux code, including its two 512-byte ADVs.
    if (unit==4096) {
        if (type!=VFAT || boot[13]>16 || capacity>0xffffffffULL*512 ||
            (boot[14]+256u*boot[15])>8191 || (boot[22]+256u*boot[23])>8191 ||
            (boot[17]+256u*boot[18])%128) return 8;
        sector_t slices[sizeof image/512];
        const unsigned pages=(size+511)/512;
        for (unsigned i=0;i<pages+2;++i) slices[i]=sectors[i/8]*8+i%8;
        memset(image+size,0,count*unit-size);
        memcpy(image+pages*512,syslinux_adv,sizeof syslinux_adv);
        SECTOR_SIZE=512;
        SECTOR_SHIFT=9;
        if (syslinux_patch(slices,pages+2,0,0,"",NULL)<0) return 8;
    } else if (syslinux_patch(sectors,count,0,0,"",NULL)<0) return 8;
    for (int i=0;i<count;i++)
        if (pwrite(fd,image+i*unit,unit,sectors[i]*unit)!=unit) return 9;
    syslinux_make_bootsect(boot,type);
    if (unit==4096 && type==VFAT && !boot[22] && !boot[23]) {
        unsigned backup=boot[50]+256u*boot[51],reserved=boot[14]+256u*boot[15];
        if (backup && backup!=65535 && (backup>=reserved ||
            pwrite(fd,boot,unit,backup*unit)!=unit)) return 10;
    }
    if (pwrite(fd,boot,unit,0)!=unit || fsync(fd) || close(fd)) return 10;
    return 0;
}
