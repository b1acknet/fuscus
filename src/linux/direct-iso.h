// SPDX-License-Identifier: GPL-3.0-or-later
// Included by the privileged writer. ISO parsing stays in the Qt process.
#include <sys/wait.h>
#include <sys/sysmacros.h>
#include <grp.h>
#include <pwd.h>

// A closed progress pipe cancels a confirmed operation. Reap the child
// before releasing its partition or removing the temporary mount points.
static int waitDirectChild(pid_t child,int *status)
{
    if (child<=0) return 0;
    int stopping=0;
    for (;;) {
        pid_t result=waitpid(child,status,WNOHANG);
        if (result==child) return !stopping;
        if (result<0) {
            if (errno==EINTR) continue;
            return 0;
        }
        if (stopping || cancelled()) {
            if (!stopping) kill(child,SIGTERM);
            if (++stopping==20) kill(child,SIGKILL);
        }
        usleep(50000);
    }
}

static int directTool(int fd, char *const args[], const char *input)
{
    int channel[2];
    if (cancelled() || pipe2(channel,O_CLOEXEC)) return 0;
    pid_t child=fork();
    if (!child) {
        if (dup2(channel[0],0)<0 || dup2(2,1)<0 ||
            (fd!=3 && dup2(fd,3)<0) || fcntl(3,F_SETFD,0)<0) _exit(125);
        char *const env[]={"PATH=/usr/sbin:/usr/bin","LC_ALL=C",NULL};
        execve(args[0],args,env);
        _exit(127);
    }
    close(channel[0]);
    size_t len=strlen(input);
    int sent=!len || write(channel[1],input,len)==(ssize_t)len;
    close(channel[1]);
    int status;
    if (!waitDirectChild(child,&status)) return 0;
    if (sent && WIFEXITED(status) && WEXITSTATUS(status)==0) return 1;
    fprintf(stderr,"%s: exited with status %d\n",args[0],status);
    return 0;
}

static int directPartition(const Disk *disk, unsigned index, u64 start, u64 length)
{
    char sys[128], dev[80];
    snprintf(sys,sizeof sys,"%s/%s%u",disk->path+5,disk->path+5,index);
    snprintf(dev,sizeof dev,"%s%u",disk->path,index);
    for (int i=0;i<50 && sameDisk(disk) && !cancelled();++i) {
        char value[32];
        unsigned major_id,minor_id;
        if (field(sys,"dev",value,sizeof value) &&
            sscanf(value,"%u:%u",&major_id,&minor_id)==2) {
            int fd=open(dev,O_RDWR|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
            if (fd>=0) {
                struct stat st;
                u64 seq, bytes;
                unsigned sector;
                if (!fstat(fd,&st) && S_ISBLK(st.st_mode) &&
                    st.st_rdev==makedev(major_id,minor_id) &&
                    !ioctl(fd,BLKGETDISKSEQ,&seq) && seq==disk->seq &&
                    !ioctl(fd,BLKSSZGET,&sector) && sector==disk->sector &&
                    !ioctl(fd,BLKGETSIZE64,&bytes) && bytes==length*disk->sector &&
                    number(sys,"start")==start*(disk->sector/512)) return fd;
                close(fd);
            }
        }
        usleep(100000);
    }
    return -1;
}

static int readPayload(size_t size)
{
    size_t received=0;
    while (received<size) {
        ssize_t n=read(STDIN_FILENO,buf+received,size-received);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return 0;
        received+=(size_t)n;
    }
    return 1;
}

#include "mbr4k.h"
// Write the bootstrap last, preserving the disk ID and partition records.
static int install4k(int fd,const Disk *disk,unsigned char *core,size_t size,u64 start)
{
    unsigned char first[4096];
    const size_t blocks=(size+4095)/4096;
    if (disk->sector!=4096 || disk->size>0xffffffffULL*512 ||
        blocks>112 || start<blocks+2 || (size && size<=512) ||
        !sameDisk(disk) || cancelled() || pread(fd,first,4096,0)!=4096 ||
        first[510]!=0x55 || first[511]!=0xaa || first[446]!=0x80) return 0;
    if (pwrite(fd,edd4k,4096,4096)!=4096) return 0;
    if (size) {
        memset(core+size,0,blocks*4096-size);
        if (pwrite(fd,core,blocks*4096,8192)!=(ssize_t)(blocks*4096)) return 0;
    }
    memcpy(first,mbr4k,440);
    first[436]=(unsigned char)blocks;
    return !fsync(fd) && !cancelled() && sameDisk(disk) &&
        pwrite(fd,first,4096,0)==4096 && !fsync(fd);
}

static int installDirectGrub(const Disk *disk, size_t size, u64 firstSector)
{
    #include "../ms-sys/inc/mbr_grub2.h"
    if (!size || size>firstSector*disk->sector-512 || size>sizeof buf || !readPayload(size)) return 0;
    if (!sameDisk(disk) || cancelled()) return 0;
    int fd=open(disk->path,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return 0;
    u64 seq;
    int ok=!ioctl(fd,BLKGETDISKSEQ,&seq) && seq==disk->seq &&
        (disk->sector==4096?install4k(fd,disk,buf,size,firstSector):
        (pwrite(fd,buf,size,512)==(ssize_t)size &&
        pwrite(fd,mbr_grub2_0x0,sizeof mbr_grub2_0x0,0)==sizeof mbr_grub2_0x0 && !fsync(fd)));
    close(fd);
    return ok;
}

// Install Windows BIOS boot code without touching either BPB or FSInfo.
static int directWindowsBoot(int disk, int part, int ntfs,int rufus)
{
    #include "../ms-sys/inc/mbr_win7.h"
    #include "../ms-sys/inc/mbr_rufus.h"
    #include "../ms-sys/inc/br_ntfs_0x0.h"
    #include "../ms-sys/inc/br_ntfs_0x54.h"
    #include "../ms-sys/inc/br_fat32_0x0.h"
    #include "../ms-sys/inc/br_fat32pe_0x52.h"
    #include "../ms-sys/inc/br_fat32pe_0x3f0.h"
    #include "../ms-sys/inc/br_fat32pe_0x1800.h"
    if (pwrite(disk,rufus?mbr_rufus_0x0:mbr_win7_0x0,440,0)!=440 || fsync(disk)) return 0;
    if (ntfs) {
        return pwrite(part,br_ntfs_0x0,sizeof br_ntfs_0x0,0)==sizeof br_ntfs_0x0 &&
            pwrite(part,br_ntfs_0x54,sizeof br_ntfs_0x54,0x54)==sizeof br_ntfs_0x54;
    }
    for (int base=0;base<=3072;base+=3072) {
        if (pwrite(part,br_fat32_0x0,sizeof br_fat32_0x0,base)!=sizeof br_fat32_0x0 ||
            pwrite(part,br_fat32pe_0x52,512-0x52,base+0x52)!=512-0x52 ||
            pwrite(part,br_fat32pe_0x3f0+16,sizeof br_fat32pe_0x3f0-16,base+0x400)!=sizeof br_fat32pe_0x3f0-16 ||
            pwrite(part,br_fat32pe_0x1800,sizeof br_fat32pe_0x1800,base+0x1800)!=sizeof br_fat32pe_0x1800)
            return 0;
    }
    return 1;
}

// Never execute a caller-supplied installer as root. Only the selected
// partition is inherited by the unprivileged Syslinux helper.
static int directSyslinux(int part,const char *workspace,uid_t uid)
{
    struct passwd *user=getpwuid(uid);
    if (!uid || !user || cancelled()) return 0;
    pid_t child=fork();
    if (!child) {
        if (initgroups(user->pw_name,user->pw_gid) || setgid(user->pw_gid) ||
            setuid(uid) || chdir(workspace) || dup2(2,1)<0 ||
            (part!=3 && dup2(part,3)<0) || fcntl(3,F_SETFD,0)<0) _exit(125);
        char *const args[]={"./syslinux","--partition-fd","ldlinux.sys","ldlinux.bss",NULL};
        char *const env[]={"PATH=/usr/bin:/bin","LC_ALL=C",NULL};
        execve(args[0],args,env);
        _exit(127);
    }
    int status;
    if (!waitDirectChild(child,&status)) return 0;
    return WIFEXITED(status) && WEXITSTATUS(status)==0 && !fsync(part);
}

static int formatLivePartition(const Disk *disk,int part,unsigned casper)
{
    char directory[]="/run/fuscus-persistence-XXXXXX";
    if (!mkdtemp(directory)) return 0;
    char conf[96];
    snprintf(conf,sizeof conf,"%s/persistence.conf",directory);
    int config=casper?-1:open(conf,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0644);
    int configured=casper;
    if (config>=0) {
        configured=write(config,"/ union\n",8)==8;
        close(config);
    }
    char *mkfs[]={"/usr/sbin/mkfs.ext4","-F","-b","4096","-L",casper==2?"writable":casper?"casper-rw":"persistence",
        "-d",directory,"/proc/self/fd/3",NULL};
    int ok=configured && !cancelled() && sameDisk(disk) && directTool(part,mkfs,"") && !fsync(part);
    if (!casper) unlink(conf);
    rmdir(directory);
    return ok;
}

#include "large-fat.h"
static int directIso(const char *command, const Disk *disk, int fd, const char *workspace)
{
    char scheme[4], fs[5], profileName[12];
    unsigned cluster, flags;
    int used=0;
    u64 liveBytes=0;
    if (!strncmp(command,"live ",5)) {
        if (sscanf(command,"live %llu %n",&liveBytes,&used)!=1 || !used ||
            liveBytes<256ULL*1048576 || liveBytes%1048576 || liveBytes>=disk->size) {
            close(fd);
            return 2;
        }
        command+=used;
        used=0;
    }
    if (sscanf(command,"iso %3s %4s %u %u %11s %n",
        scheme,fs,&cluster,&flags,profileName,&used)!=5 || !used || flags>2047) {
        close(fd);
        return 2;
    }
    const int gpt=!strcmp(scheme,"gpt"), mbr=!strcmp(scheme,"mbr");
    const int ntfs=!strcmp(fs,"ntfs"), fat16=!strcmp(fs,"fat"), fat32=!strcmp(fs,"fat2");
    const int fat=fat16 || fat32, exfat=!strcmp(fs,"exft");
    const int windows=flags&1, loader=flags&2, full=flags&4, legacy=flags&8, isolinux=flags&16;
    const int systemSyslinux=flags&32;
    const SurfaceProfile *profile=strcmp(profileName,"-")?profileFor(profileName):NULL;
    const unsigned sector=disk->sector;
    const int grub4k=flags&64;
    const int efiMbr=mbr && sector==4096 && !isolinux && !grub4k;
    if ((!gpt && !mbr) || (!ntfs && !fat && !exfat) || (sector!=512 && sector!=4096) ||
        access("/usr/sbin/sfdisk",X_OK) ||
        ((fat || (loader && sector==4096)) && access("/usr/sbin/mkfs.fat",X_OK)) ||
        (ntfs && access("/usr/sbin/mkfs.ntfs",X_OK)) ||
        (liveBytes && access("/usr/sbin/mkfs.ext4",X_OK)) ||
        (grub4k && (!mbr || sector!=4096 || windows || isolinux || exfat || (ntfs && !loader))) ||
        (sector==4096 && (isolinux || grub4k) && disk->size>0xffffffffULL*512) ||
        (efiMbr && (exfat || (ntfs && !loader))) ||
        (mbr && windows && sector!=512) || (legacy && (!mbr || sector!=512 || loader)) ||
        (loader && !ntfs && !exfat) ||
        (exfat && (!loader || liveBytes || windows || access("/usr/sbin/mkfs.exfat",X_OK))) ||
        (ntfs && gpt && !loader) ||
        (liveBytes && (!gpt || windows || fat16)) || (fat16 && windows && mbr) ||
        (isolinux && (!mbr || !fat || (sector==4096 && systemSyslinux) || windows)) ||
        (systemSyslinux && (!isolinux || access("/usr/bin/syslinux",X_OK))) ||
        (strcmp(profileName,"-") && !profile) ||
        (cluster && (cluster<sector || cluster>(exfat?32u*1048576:65536u) || (cluster&(cluster-1))))) {
        close(fd);
        return 2;
    }
    const char *label=command+used;
    const char *uid=getenv("PKEXEC_UID");
    if (!uid || !*uid || strlen(uid)>10 || uid[strspn(uid,"0123456789")] ||
        !*label || strlen(label)>11 || label[strspn(label,"ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 _-")]) {
        close(fd);
        return 2;
    }
    char directory[]="/run/fuscus-XXXXXX", mountpoint[64];
    if (!mkdtemp(directory)) { close(fd); return 7; }
    snprintf(mountpoint,sizeof mountpoint,"%s/volume",directory);
    int rc=7, part=-1, mounted=0, espMounted=0;
    char espPath[64];
    snprintf(espPath,sizeof espPath,"%s/esp",directory);
    if (chmod(directory,0711) || mkdir(mountpoint,0700)) goto done;
    if (cancelled()) { rc=9; goto done; }
    if (!sameDisk(disk)) goto done;
    char *partition[]={"/usr/sbin/sfdisk","--wipe","always","--wipe-partitions","always",
        "--no-reread","--no-tell-kernel","/proc/self/fd/3",NULL};
    const u64 total=disk->size/sector, alignment=1048576/sector;
    const u64 units=(cluster?cluster:sector)/sector;
    const u64 start=legacy?2*((63+units-1)/units)*units:alignment;
    if (total<=alignment+63) { rc=2; goto done; }
    const u64 extra=legacy?((total-63)/63)*63:0;
    const u64 efi=loader?alignment*(sector==4096?320:1):0;
    const u64 live=liveBytes/sector;
    const u64 backup=1+16384/sector; // GPT header and 128 entries
    const u64 limit=legacy?extra:total-(gpt?backup:0);
    if (limit<=start+efi+63 || live>=limit-start-efi-63) goto done;
    const u64 step=legacy?63:alignment;
    const u64 length=(limit-start-efi-live)/step*step;
    if (!length || (live && length<320*alignment) || (mbr && total>0x100000000ULL)) { rc=2; goto done; }
    char layout[384];
    int n=snprintf(layout,sizeof layout,"label: %s\nstart=%llu, size=%llu, type=%s%s\n",
        gpt?"gpt":"dos",start,length,gpt?(!fat?"EBD0A0A2-B9E5-4433-87C0-68B6B72699C7":"uefi"):
        (!fat?"7":efiMbr?"ef":fat16?"e":"c"),mbr && !efiMbr?", bootable":"");
    if (n<0 || (size_t)n>=sizeof layout) goto done;
    if (loader) snprintf(layout+n,sizeof layout-n,"start=%llu, size=%llu, type=%s\n",
        start+length,efi,gpt?"uefi":"ef");
    if (legacy) snprintf(layout+n,sizeof layout-n,"start=%llu, size=63, type=ea\n",extra);
    if (live) {
        size_t pos=strlen(layout);
        n=snprintf(layout+pos,sizeof layout-pos,"start=%llu, size=%llu, type=linux\n",
            start+length+efi,live);
        if (n<0 || (size_t)n>=sizeof layout-pos) goto done;
    }
    if (profile && (rc=surfaceWithTags(fd,disk->size,profile,profileName[0]!='~'))) goto done;
    if (full) {
        memset(buf,0,sizeof buf);
        int previous=-1;
        for (u64 offset=0;offset<disk->size;offset+=sizeof buf) {
            if (cancelled()) { rc=9; goto done; }
            size_t count=disk->size-offset<sizeof buf ? disk->size-offset : sizeof buf;
            if (pwrite(fd,buf,count,offset)!=(ssize_t)count) { rc=4; goto done; }
            int percent=(int)(100.0*(offset+count)/disk->size);
            if (percent!=previous) {
                if (printf("WIPE %d\n",percent)<0 || fflush(stdout)) { rc=9; goto done; }
                previous=percent;
            }
        }
        if (fsync(fd)) { rc=4; goto done; }
    }
    rc=7;
    if (!sameDisk(disk) || !directTool(fd,partition,layout)) goto done;
    if (mbr) {
        // Preserve the generated disk ID, table and signature. On 4Kn the
        // first logical sector contains another 3584 bytes after the MBR.
        if (pread(fd,buf,sector,0)!=(ssize_t)sector) goto done;
        memset(buf,0,440);
        if (pwrite(fd,buf,sector,0)!=(ssize_t)sector) goto done;
    }
    if (fsync(fd) || ioctl(fd,BLKRRPART)) goto done;
    // Release the whole-device claim before mounting a partition.
    close(fd);
    fd=-1;
    part=directPartition(disk,1,start,length);
    if (cancelled()) { rc=9; goto done; }
    if (part<0) goto done;
    if (loader && sector==512) {
        if (!readPayload(1048576) || cancelled()) goto done;
        int esp=directPartition(disk,2,start+length,efi);
        if (esp<0) goto done;
        int ok=pwrite(esp,buf,1048576,0)==1048576 && !fsync(esp);
        close(esp);
        if (!ok) goto done;
    }
    char sectors[12], sectorSize[12], startSector[24], clusterSize[12];
    snprintf(sectors,sizeof sectors,"%u",cluster/sector);
    snprintf(sectorSize,sizeof sectorSize,"%u",sector);
    snprintf(startSector,sizeof startSector,"%llu",start);
    snprintf(clusterSize,sizeof clusterSize,"%u",cluster);
    char *fatArgs[22]={"/usr/sbin/mkfs.fat","-F",fat16?"16":"32","-h",startSector,
        "-S",sectorSize,"-g","255/63","-n",(char *)label};
    char *ntArgs[22]={"/usr/sbin/mkfs.ntfs","-F","-s",sectorSize,
        "-p",startSector,"-L",(char *)label};
    char *exArgs[12]={"/usr/sbin/mkfs.exfat","-L",(char *)label};
    char **format=ntfs?ntArgs:exfat?exArgs:fatArgs;
    int arg=ntfs?8:exfat?3:11;
    if (ntfs) {
        format[arg++]="-Q";
        if (!(flags&1024)) format[arg++]="-I";
        if ((flags&512) && cluster<=4096) format[arg++]="-C";
    }
    if (cluster) {
        format[arg++]=fat?"-s":"-c";
        format[arg++]=fat?sectors:clusterSize;
    }
    format[arg]="/proc/self/fd/3";
    int formatted=(fat32 && (flags&256)) ?
        largeFat32(part,length,start,sector,cluster,label,cancelled) : directTool(part,format,"");
    if (!formatted || fsync(part) || !sameDisk(disk) || cancelled()) goto done;
    if (mbr && windows) {
        fd=open(disk->path,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
        u64 seq;
        if (fd<0 || ioctl(fd,BLKGETDISKSEQ,&seq) || seq!=disk->seq ||
            !directWindowsBoot(fd,part,ntfs,flags&128) || fsync(part)) goto done;
        close(fd);
        fd=-1;
    }
    if (systemSyslinux) {
        char *install[]={"/usr/bin/syslinux","--install","/proc/self/fd/3",NULL};
        if (!directTool(part,install,"") || !sameDisk(disk) || fsync(part)) goto done;
    }
    char source[48], options[80];
    snprintf(source,sizeof source,"/proc/self/fd/%d",part);
    snprintf(options,sizeof options,"uid=%s,fmask=0177,dmask=0077%s",uid,fat?",utf8=1":"");
    if (loader && sector==4096) {
        if (mkdir(espPath,0700)) goto done;
        int esp=directPartition(disk,2,start+length,efi);
        if (esp<0) goto done;
        char *args[]={"/usr/sbin/mkfs.fat","-F","32","-S","4096","-s","1",
            "-n","RUFUS_BOOT","/proc/self/fd/3",NULL};
        char device[48], masks[80];
        snprintf(device,sizeof device,"/proc/self/fd/%d",esp);
        snprintf(masks,sizeof masks,"uid=%s,fmask=0177,dmask=0077",uid);
        espMounted=directTool(esp,args,"") && !fsync(esp) && sameDisk(disk) && !cancelled() &&
            !mount(device,espPath,"vfat",MS_NODEV|MS_NOSUID|MS_NOEXEC,masks);
        close(esp);
        if (!espMounted) goto done;
    }
    const char *driver=ntfs?"ntfs3":exfat?"exfat":"vfat";
    if (mount(source,mountpoint,driver,MS_NODEV|MS_NOSUID|MS_NOEXEC,options)) {
        fprintf(stderr,"mount %s: %s\n",driver,strerror(errno));
        goto done;
    }
    mounted=1;
    char reply[32];
    rc=9;
    if (printf("ISO %s\n",mountpoint)>0 && !fflush(stdout) &&
        readCommand(reply,sizeof reply)>0) {
        unsigned coreSize;
        int end=0;
        if (cancelled() || !strcmp(reply,"cancel")) goto done;
        if (!sameDisk(disk)) { rc=7; goto done; }
        if (live) {
            unsigned casper;
            if (sscanf(reply,"live %u%n",&casper,&end)!=1 || reply[end] || casper>2) goto done;
            int data=directPartition(disk,loader?3:2,start+length+efi,live);
            if (data<0) { rc=7; goto done; }
            int ok=formatLivePartition(disk,data,casper);
            close(data);
            if (!ok) { rc=4; goto done; }
        } else if ((grub4k || strcmp(reply,"done")) &&
            (!mbr || isolinux || (sector!=512 && !grub4k) || sscanf(reply,"grub %u%n",&coreSize,&end)!=1 ||
             reply[end] || !installDirectGrub(disk,coreSize,start))) { rc=4; goto done; }
        int volume=open(mountpoint,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        rc=volume<0 || syncfs(volume)?4:0;
        if (volume>=0) close(volume);
    }
done:
    if (espMounted) {
        int volume=open(espPath,O_RDONLY|O_DIRECTORY|O_CLOEXEC);
        if (volume<0 || syncfs(volume)) rc=4;
        if (volume>=0) close(volume);
        if (umount2(espPath,0)) rc=7;
    }
    rmdir(espPath);
    if (mounted && umount2(mountpoint,0)) {
        fprintf(stderr,"umount %s: %s\n",mountpoint,strerror(errno));
        rc=7;
    }
    if (!rc && !sameDisk(disk)) rc=7;
    if (!rc && isolinux) {
        #include "../ms-sys/inc/mbr_syslinux.h"
        unsigned long owner=strtoul(uid,NULL,10);
        u64 seq;
        rc=4;
        if ((uid_t)owner==owner && sameDisk(disk) &&
            (systemSyslinux || directSyslinux(part,workspace,(uid_t)owner)) && !cancelled()) {
            fd=open(disk->path,O_RDWR|O_CLOEXEC|O_NOFOLLOW);
            if (fd>=0 && !ioctl(fd,BLKGETDISKSEQ,&seq) && seq==disk->seq &&
                (sector==4096?install4k(fd,disk,NULL,0,start):
                 (pwrite(fd,mbr_syslinux_0x0,440,0)==440 && !fsync(fd)))) rc=0;
        }
    }
    if (cancelled()) rc=9;
    if (part>=0) close(part);
    if (fd>=0) close(fd);
    rmdir(mountpoint);
    rmdir(directory);
    return finishWrite(disk,rc);
}
