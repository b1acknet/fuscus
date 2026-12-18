// SPDX-License-Identifier: GPL-3.0-or-later
// Only called with an exclusive descriptor after confirmation.
static int zeroVolume(int fd,u64 size,int fast,const Disk *disk)
{
    static const unsigned char zeros[BLOCK];
    int previous=-1;
    for (int pass=0;pass<2;pass++) {
        for (u64 pos=0;pos<size;pos+=BLOCK) {
            if (cancelled()) return 9;
            if (disk && !(pos%(256ULL*BLOCK)) && !sameDisk(disk)) return 7;
            size_t n=size-pos>BLOCK?BLOCK:size-pos;
            int empty=0;
            if (fast || pass) {
                if (pread(fd,buf,n,pos)!=(ssize_t)n) return 5;
                empty=!memcmp(buf,zeros,n);
            }
            if (pass && !empty) return 6;
            if (!pass && !empty && pwrite(fd,zeros,n,pos)!=(ssize_t)n) return 4;
            int percent=pass*50+(int)(50.0*(pos+n)/size);
            if (previous!=percent && (printf("%d\n",percent)<0 || fflush(stdout))) return 9;
            previous=percent;
        }
        if (!pass && fsync(fd)) return 4;
    }
    return 0;
}
#ifndef TEST
#include <linux/usbdevice_fs.h>
static int usbField(const char *root,const char *name,unsigned *a,unsigned *b)
{
    char path[PATH_MAX+32];
    snprintf(path,sizeof path,"%s/%s",root,name);
    FILE *f=fopen(path,"r");
    if (!f) return 0;
    int ok=b?fscanf(f,"%u:%u",a,b)==2:fscanf(f,"%u",a)==1;
    fclose(f);
    return ok;
}

static int resetSelectedUsb(const Disk *disk)
{
    char link[96],path[PATH_MAX],node[64];
    snprintf(link,sizeof link,"/sys/block/%s",disk->path+5);
    if (!realpath(link,path)) return 7;
    for (char *end;(end=strrchr(path,'/'))!=NULL;) {
        *end=0;
        unsigned bus,dev,maj,min,count;
        // Only the immediate parent of the storage interface may be reset.
        const char *child=end+1;
        if (!strchr(child,'-') || !strchr(child,':')) continue;
        const char *parent=strrchr(path,'/');
        if (!parent || strncmp(child,parent+1,strlen(parent+1)) ||
            child[strlen(parent+1)]!=':' || !usbField(path,"busnum",&bus,NULL)) return 7;
        if (!usbField(path,"devnum",&dev,NULL) || !usbField(path,"dev",&maj,&min) ||
            !usbField(path,"bNumInterfaces",&count,NULL) || count!=1 ||
            !strchr(strrchr(path,'/')+1,'-')) return 7;
        // Never reset a device shared with a second disk or interface.
        DIR *devices=opendir("/sys/block");
        if (!devices) return 7;
        int single=1;
        struct dirent *entry;
        while ((entry=readdir(devices))) {
            char sys[300],other[PATH_MAX];
            if (entry->d_name[0]=='.' || !strcmp(entry->d_name,disk->path+5)) continue;
            snprintf(sys,sizeof sys,"/sys/block/%s",entry->d_name);
            if (!realpath(sys,other) || (!strncmp(other,path,strlen(path)) && other[strlen(path)]=='/')) single=0;
        }
        closedir(devices);
        if (!single || !bus || !dev) return 7;
        snprintf(node,sizeof node,"/dev/bus/usb/%03u/%03u",bus,dev);
        int usb=open(node,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
        if (usb<0) return 7;
        struct stat st;
        int ok=!fstat(usb,&st) && S_ISCHR(st.st_mode) && st.st_rdev==makedev(maj,min) &&
            sameDisk(disk) && !cancelled() && ioctl(usb,USBDEVFS_RESET,0)==0;
        close(usb);
        return ok?0:7;
    }
    return 7;
}

static int toggleEsp(int fd,const Disk *disk)
{
    unsigned char header[4096],first[4096],pbr[4096];
    const unsigned unit=disk->sector;
    if ((unit!=512 && unit!=4096) || pread(fd,header,unit,unit)!=unit ||
        memcmp(header,"EFI PART",8) || !isoLe(header+80,4) ||
        isoLe(header+84,4)!=128 || isoLe(header+72,8)!=2 ||
        pread(fd,first,unit,2*unit)!=unit) return 2;
    static const unsigned char esp[]={0x28,0x73,0x2a,0xc1,0x1f,0xf8,0xd2,0x11,0xba,0x4b,0,0xa0,0xc9,0x3e,0xc9,0x3b};
    static const unsigned char data[]={0xa2,0xa0,0xd0,0xeb,0xe5,0xb9,0x33,0x44,0x87,0xc0,0x68,0xb6,0xb7,0x26,0x99,0xc7};
    int wasEsp=!memcmp(first,esp,16);
    u64 start=isoLe(first+32,8);
    if ((!wasEsp && memcmp(first,data,16)) || start<isoLe(header+40,8) ||
        start>isoLe(first+40,8) || isoLe(first+40,8)>=disk->size/unit ||
        pread(fd,pbr,unit,start*unit)!=unit || isoLe(pbr+11,2)!=unit ||
        isoLe(pbr+510,2)!=0xaa55 || (memcmp(pbr+54,"FAT16   ",8) && memcmp(pbr+82,"FAT32   ",8))) return 2;
    char *verify[]={"/usr/sbin/sfdisk","--verify","/proc/self/fd/3",NULL};
    char *set[]={"/usr/sbin/sfdisk","--no-reread","--no-tell-kernel","--part-type","/proc/self/fd/3","1",
        wasEsp?"EBD0A0A2-B9E5-4433-87C0-68B6B72699C7":"C12A7328-F81F-11D2-BA4B-00A0C93EC93B",NULL};
    if (!directTool(fd,verify,"") || !sameDisk(disk) || cancelled() ||
        !directTool(fd,set,"") || fsync(fd) || !directTool(fd,verify,"") ||
        pread(fd,header,unit,2*unit)!=unit || memcmp(header,wasEsp?data:esp,16) ||
        memcmp(header+16,first+16,unit-16)) return 7;
    return 0;
}
#endif
