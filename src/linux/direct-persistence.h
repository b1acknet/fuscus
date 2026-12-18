// SPDX-License-Identifier: GPL-3.0-or-later
// Append persistence to the copied hybrid ISO on the selected block device.
#include <grp.h>
#include <pwd.h>
#include <sys/fsuid.h>

static int openCallerImage(const char *path)
{
    const char *uidText=getenv("PKEXEC_UID");
    if (!uidText || !*uidText || strlen(uidText)>10 ||
        uidText[strspn(uidText,"0123456789")]) return -1;
    unsigned long value=strtoul(uidText,NULL,10);
    if ((uid_t)value!=value) return -1;
    struct passwd *user=getpwuid((uid_t)value);
    if (!user || !user->pw_uid || setgroups(0,NULL)) return -1;
    gid_t gid=user->pw_gid, oldGid=setfsgid(gid);
    uid_t uid=user->pw_uid, oldUid=setfsuid(uid);
    int fd=-1;
    if ((uid_t)setfsuid(uid)==uid && (gid_t)setfsgid(gid)==gid)
        fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    setfsuid(oldUid);
    setfsgid(oldGid);
    return fd;
}

struct IsoPatch {
    u64 offset;
    size_t size;
    unsigned char *data;
};

static int writeIsoPatch(int fd, const struct IsoPatch *patch)
{
    // The descriptor belongs to the confirmed USB. Rewrite whole logical sectors.
    u64 start=patch->offset & ~511ULL;
    size_t size=CEILING_ALIGN(patch->offset-start+patch->size,512);
    if (size>sizeof buf || pread(fd,buf,size,start)!=(ssize_t)size) return 0;
    memcpy(buf+patch->offset-start,patch->data,patch->size);
    return pwrite(fd,buf,size,start)==(ssize_t)size;
}

static u64 isoLe(const unsigned char *bytes,unsigned count)
{
    u64 value=0;
    for (unsigned i=0;i<count;i++) value|=(u64)bytes[i]<<(i*8);
    return value;
}

// Reject a full or overlapping table before overwriting the target.
static int persistenceSpace(int src,const unsigned char *header,u64 sourceBytes,
                            u64 start,int gpt)
{
    int freeSlot=0;
    if (!gpt) {
        for (unsigned i=0;i<4;i++) {
            const unsigned char *entry=header+446+i*16;
            const unsigned type=entry[4];
            const u64 first=isoLe(entry+8,4), length=isoLe(entry+12,4);
            if (!type && !length) { freeSlot=1; continue; }
            if (!type || !length || first+length>start) return 0;
        }
        return freeSlot;
    }
    const unsigned char *table=header+512;
    const u64 lba=isoLe(table+72,8), count=isoLe(table+80,4), size=isoLe(table+84,4);
    if (isoLe(table+12,4)<92 || isoLe(table+12,4)>512 ||
        isoLe(table+24,8)!=1 || lba<2 || lba>sourceBytes/512 ||
        !count || count>128 || size<128 || size>4096 ||
        count*size>sourceBytes-lba*512) return 0;
    unsigned char entry[128], empty[16]={0};
    for (u64 i=0;i<count;i++) {
        if (cancelled() || pread(src,entry,sizeof entry,lba*512+i*size)!=sizeof entry) return 0;
        if (!memcmp(entry,empty,sizeof empty)) { freeSlot=1; continue; }
        const u64 first=isoLe(entry+32,8), last=isoLe(entry+40,8);
        if (first>last || last>=start) return 0;
    }
    return freeSlot;
}

static int directPersistence(const char *cmd,const char *image,const Disk *disk,int fd)
{
    unsigned casper,count;
    u64 length;
    char profileName[12];
    int end=0,rc=2,part=-1,src=-1;
    struct IsoPatch patches[16]={{0}};
    unsigned char header[1024];
    struct stat st;
    if (access("/usr/sbin/sfdisk",X_OK) || access("/usr/sbin/mkfs.ext4",X_OK)) goto done;
    if (sscanf(cmd,"persist %llu %u %u %11s%n",
        &length,&casper,&count,profileName,&end)!=4 || cmd[end] ||
        disk->sector!=512 || length<256ULL*1048576 || length%512 ||
        count>16 || casper>2) goto done;
    const SurfaceProfile *profile=strcmp(profileName,"-")?profileFor(profileName):NULL;
    if (strcmp(profileName,"-") && !profile) goto done;
    src=openCallerImage(image);
    if (src<0 || fstat(src,&st) || !S_ISREG(st.st_mode) ||
        st.st_size<32768 || (u64)st.st_size>disk->size ||
        pread(src,header,sizeof header,0)!=sizeof header ||
        header[510]!=0x55 || header[511]!=0xaa) goto done;
    int gpt=!memcmp(header+512,"EFI PART",8);
    u64 start=CEILING_ALIGN((u64)st.st_size,1048576);
    if (start>disk->size || (gpt && disk->size-start<1048576) ||
        length>disk->size-start-(gpt?1048576:0) ||
        (!gpt && disk->size/512>0x100000000ULL) ||
        !persistenceSpace(src,header,st.st_size,start/512,gpt)) goto done;
    for (unsigned i=0;i<count;i++) {
        char descriptor[96];
        u64 offset;
        unsigned bytes;
        int used=0;
        if (readCommand(descriptor,sizeof descriptor)<=0 ||
            sscanf(descriptor,"%llu %u%n",&offset,&bytes,&used)!=2 || descriptor[used] ||
            !bytes || bytes>1048576 || offset<32768 || offset>(u64)st.st_size ||
            bytes>(u64)st.st_size-offset || !readPayload(bytes)) goto done;
        patches[i].data=malloc(bytes);
        if (!patches[i].data) goto done;
        patches[i].offset=offset;
        patches[i].size=bytes;
        memcpy(patches[i].data,buf,bytes);
    }
    if (profile && (rc=surfaceWithTags(fd,disk->size,profile,profileName[0]!='~'))) goto done;
    rc=transfer(src,fd,st.st_size,disk->size,512,0);
    if (rc) goto done;
    rc=4;
    if (cancelled()) { rc=9; goto done; }
    if (printf("PERSISTENCE\n")<0 || fflush(stdout)) { rc=9; goto done; }
    for (unsigned i=0;i<count;i++) {
        if (cancelled()) { rc=9; goto done; }
        if (!writeIsoPatch(fd,&patches[i])) goto done;
    }
    // A stale GPT backup at the end of the target must not win over the
    // backup from the source hybrid when sfdisk opens the disk.
    if (disk->size-(u64)st.st_size>=33*512) {
        memset(buf,0,33*512);
        if (pwrite(fd,buf,33*512,disk->size-33*512)!=33*512) goto done;
    }
    if (cancelled()) { rc=9; goto done; }
    if (gpt) {
        char *relocate[]={"/usr/sbin/sfdisk","--no-reread","--no-tell-kernel",
            "--relocate","gpt-bak-std","/proc/self/fd/3",NULL};
        if (!directTool(fd,relocate,"")) goto done;
    }
    char layout[128];
    snprintf(layout,sizeof layout,"start=%llu, size=%llu, type=%s\n",
        start/512,length/512,gpt?"linux":"83");
    char *append[]={"/usr/sbin/sfdisk","--append","--no-reread","--no-tell-kernel",
        "--wipe","never","/proc/self/fd/3",NULL};
    if (cancelled()) { rc=9; goto done; }
    if (!directTool(fd,append,layout) || fsync(fd) || ioctl(fd,BLKRRPART)) goto done;
    close(fd);
    fd=-1;
    // Hybrid images need not use consecutive partition indexes.
    for (unsigned i=1;i<=128;i++) {
        char sys[128];
        snprintf(sys,sizeof sys,"%s/%s%u",disk->path+5,disk->path+5,i);
        if (number(sys,"start")!=start/512) continue;
        part=directPartition(disk,i,start/512,length/512);
        break;
    }
    if (part<0) goto done;
    if (formatLivePartition(disk,part,casper)) rc=0;
done:
    for (unsigned i=0;i<16;i++) free(patches[i].data);
    if (src>=0) close(src);
    if (part>=0) close(part);
    if (cancelled()) rc=9;
    if (fd>=0) close(fd);
    return finishWrite(disk,rc);
}
