// SPDX-License-Identifier: GPL-3.0-or-later
#define _GNU_SOURCE
// Linux adaptation of WriteDrive in ../format.c, © 2011-2025 Pete Batard
#include "disk.h"
#include "sha256.h"
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <poll.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <sys/file.h>

#define WRITE_RETRIES 4
#define CEILING_ALIGN(x,y) ((((x)+(y)-1)/(y))*(y))
#define BLOCK (4*1024*1024)
static unsigned char buf[BLOCK];

static int lockDisk(int fd,int advisory)
{
    return !advisory || flock(fd,LOCK_EX|LOCK_NB)==0;
}

static int cancelled(void)
{
    struct pollfd channel={.fd=STDOUT_FILENO,.events=POLLIN};
    if (poll(&channel,1,0)<=0) return 0;
    if (channel.revents & (POLLERR|POLLHUP|POLLNVAL)) return 1;
    // The GUI sends only a bounded priority level on the progress socket.
    // Keep stdin exclusively for image bytes and session commands.
    if (channel.revents & POLLIN) {
        char levels[64];
        ssize_t count=recv(STDOUT_FILENO,levels,sizeof levels,MSG_DONTWAIT);
        if (count==0) return 1;
        if (count>0) {
            char level=levels[count-1];
            if (level>='0' && level<='4' && setpriority(PRIO_PROCESS,0,('2'-level)*2)) {
                puts("PRIORITY_ERROR");
                if (fflush(stdout)) return 1;
            }
        }
    }
    return 0;
}

/* Unmount mounted partitions of the target disk before and after a write.
 * Partitions are only unmounted after START and confirmation, when the
 * privileged writer has started. */
static int addDevFile(const char *path, char devs[][32], int count)
{
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char value[32];
    if (!fgets(value,sizeof value,f)) { fclose(f); return -1; }
    {
        value[strcspn(value, "\r\n")] = 0;
        if (value[0]) {
            int exists = 0;
            for (int i = 0; i < count; i++)
                if (!strcmp(devs[i], value)) exists = 1;
            if (!exists && count>=40) { fclose(f); return -1; }
            if (!exists) {
                memcpy(devs[count],value,strlen(value)+1);
                count++;
            }
        }
    }
    fclose(f);
    return count;
}

static int collectDevs(const char *name, char devs[][32])
{
    char path[384];
    int count = 0;
    snprintf(path, sizeof path, "/sys/block/%s/dev", name);
    count = addDevFile(path, devs, count);
    if (count!=1) return -1;
    snprintf(path, sizeof path, "/sys/block/%s", name);
    DIR *dir = opendir(path);
    if (!dir) return -1;
    {
        size_t name_len = strlen(name);
        struct dirent *entry;
        for (;;) {
            errno=0;
            entry=readdir(dir);
            if (!entry) { if (errno) count=-1; break; }
            if (strncmp(entry->d_name, name, name_len) ||
                !entry->d_name[name_len] ||
                entry->d_name[name_len+strspn(entry->d_name+name_len,"0123456789")]) continue;
            snprintf(path, sizeof path, "/sys/block/%s/%s/dev", name, entry->d_name);
            count = addDevFile(path, devs, count);
            if (count<0) break;
        }
        closedir(dir);
    }
    return count;
}

static void decodeMount(char *out, const char *in, size_t size)
{
    size_t pos = 0;
    while (*in && pos + 1 < size) {
        if (in[0] == '\\' && in[1] >= '0' && in[1] <= '7' &&
            in[2] >= '0' && in[2] <= '7' && in[3] >= '0' && in[3] <= '7') {
            out[pos++] = (char)(((in[1]-'0') << 6) | ((in[2]-'0') << 3) | (in[3]-'0'));
            in += 4;
        } else {
            out[pos++] = *in++;
        }
    }
    out[pos] = 0;
}

static int sameDisk(const Disk *disk)
{
    Disk current;
    return inspect_full(disk->path+5,&current,1) && current.seq==disk->seq &&
        current.size==disk->size && current.sector==disk->sector;
}

static int unmountParts(const Disk *disk)
{
    if (!sameDisk(disk)) return 0;
    const char *devpath=disk->path;
    const char *name = strrchr(devpath, '/');
    name = name ? name + 1 : devpath;
    char devs[40][32];
    int ndev = collectDevs(name, devs);
    if (ndev<=0) return 0;
    char mountpoints[32][PATH_MAX];
    u64 mountIds[32];
    int nmount = 0;
    FILE *f = fopen("/proc/self/mountinfo", "r");
    if (!f) return 0;
    char *line=NULL;
    size_t lineSize=0;
    int valid=1;
    while (getline(&line,&lineSize,f)>=0) {
        char *tokens[64];
        int count = 0;
        char *p = line;
        while (*p && count < 64) {
            while (*p == ' ') p++;
            if (!*p || *p == '\n') break;
            tokens[count++] = p;
            while (*p && *p != ' ' && *p != '\n') p++;
            if (*p == ' ' || *p == '\n') *p++ = 0;
        }
        if (count < 8) continue;
        char *dev = tokens[2];
        char *mountpoint = tokens[4];
        char *source = NULL;
        for (int i = 6; i + 2 < count; i++)
            if (tokens[i][0] == '-' && tokens[i][1] == 0) {
                source = tokens[i + 2];
                break;
            }
        int match = 0;
        for (int i = 0; i < ndev; i++)
            if (!strcmp(dev, devs[i])) { match = 1; break; }
        if (!match && source && !strncmp(dev,"0:",2)) {
            size_t length = strlen(devpath);
            if (!strncmp(source, devpath, length) &&
                source[length+strspn(source+length,"0123456789")] == 0)
                match = 1;
        }
        if (!match) continue;
        if (strlen(mountpoint)>=PATH_MAX) { valid=0; break; }
        char decoded[PATH_MAX];
        decodeMount(decoded, mountpoint, sizeof decoded);
        int duplicate = 0;
        for (int i = 0; i < nmount; i++)
            if (!strcmp(mountpoints[i], decoded)) duplicate = 1;
        if (duplicate || nmount==32) { valid=0; break; }
        mountIds[nmount]=strtoull(tokens[0],NULL,10);
        strcpy(mountpoints[nmount++], decoded);
    }
    valid=valid && feof(f) && !ferror(f);
    free(line);
    fclose(f);
    if (!valid) return 0;
    // Unmount children first. Busy volumes must stay mounted.
    for (int i=nmount-1; i>=0; --i) {
        int deepest=i;
        for (int j=0;j<i;++j)
            if (strlen(mountpoints[j])>strlen(mountpoints[deepest])) deepest=j;
        if (!sameDisk(disk)) return 0;
        // Mountinfo can change between enumeration and unmount. Refuse
        // stacked mounts or a replacement belonging to a different device.
        struct statx current;
        if (statx(AT_FDCWD,mountpoints[deepest],AT_NO_AUTOMOUNT|AT_SYMLINK_NOFOLLOW,
                  STATX_MNT_ID,&current) || !(current.stx_mask&STATX_MNT_ID) ||
            current.stx_mnt_id!=mountIds[deepest]) return 0;
        if (umount2(mountpoints[deepest],UMOUNT_NOFOLLOW) && errno!=EINVAL && errno!=ENOENT) {
            fprintf(stderr,"umount %s: %s\n",mountpoints[deepest],strerror(errno));
            return 0;
        }
        if (deepest!=i) {
            strcpy(mountpoints[deepest],mountpoints[i]);
            mountIds[deepest]=mountIds[i];
        }
    }
    return 1;
}

static int finishWrite(const Disk *disk,int rc)
{
    for (int i = 0; i < 4; i++) {
        usleep(250000);
        if (!unmountParts(disk)) {
            fprintf(stderr,"Could not verify or unmount the target after writing\n");
            return rc?rc:7;
        }
    }
    return rc;
}

static int transfer(int src, int dst, u64 size, u64 capacity, unsigned sector, int quick)
{
    HASH_CONTEXT hash;
    unsigned char expected[32];
    if (!size || !sector || BLOCK % sector || size > INT64_MAX ||
        CEILING_ALIGN(size, sector) > capacity) return 2;
    u64 padded = CEILING_ALIGN(size, sector);
    for (int pass=0; pass<2; ++pass) {
        sha256_init(&hash);
        for (u64 pos=0; pos<size; pos+=BLOCK) {
            if (cancelled()) return 9;
            // A generated filesystem image has sparse free space. Always write
            // both ends to replace any previous primary and backup GPT.
            if (quick && pos>=BLOCK && size-pos>BLOCK) {
                off_t next=lseek(src,pos,SEEK_DATA);
                if ((next<0 && errno==ENXIO) || next>=(off_t)(pos+BLOCK)) continue;
            }
            size_t n = size-pos < BLOCK ? size-pos : BLOCK;
            size_t aligned = CEILING_ALIGN(n, sector);
            if (!pass) {
                if (pread(src, buf, n, pos) != (ssize_t)n) return 3;
                memset(buf+n, 0, aligned-n);
                for (int i=1; ; i++) {
                    if (pwrite(dst, buf, aligned, pos) == (ssize_t)aligned) break;
                    if (i == WRITE_RETRIES) return 4;
                    sleep(1);
                }
            } else if (pread(dst, buf, aligned, pos) != (ssize_t)aligned) return 5;
            sha256_write(&hash, buf, aligned);
            printf("%d\n", pass*50 + (int)(50.0*(pos+aligned)/padded));
            if (fflush(stdout)) return 9;
        }
        sha256_final(&hash);
        if (!pass) {
            memcpy(expected, hash.buf, sizeof expected);
            if (fsync(dst)) return 4;
            posix_fadvise(dst, 0, padded, POSIX_FADV_DONTNEED);
        }
    }
    return memcmp(expected, hash.buf, sizeof expected) ? 6 : 0;
}

// Rufus BADBLOCK_PATTERN_* from rufus.h. The first pass also tags each
// sector with its address so aliased storage cannot pass a uniform fill.
typedef struct {
    const char *name;
    int passes;
    unsigned int values[4];
} SurfaceProfile;

static const SurfaceProfile profiles[] = {
    {"1",1,{0x55}}, {"2",2,{0x55,0xaa}},
    {"4SLC",4,{0x00,0xff,0x55,0xaa}},
    {"4MLC",4,{0x00,0xff,0x33,0xcc}},
    {"4TLC",4,{0x00,0xff,0x1c71c7,0xe38e38}}
};

static const SurfaceProfile *profileFor(const char *name)
{
    if (*name=='~') ++name;
    if (!strcmp(name,"4")) name="4SLC";
    for (size_t i=0;i<sizeof profiles/sizeof profiles[0];i++)
        if (!strcmp(name,profiles[i].name)) return &profiles[i];
    return NULL;
}

static void pattern(u64 pos, size_t n, unsigned int value, int tag, unsigned sector)
{
    if (value<=0xff) memset(buf,value,n);
    else {
        unsigned char bytes[3]={value>>16,value>>8,value};
        for (size_t i=0;i<n;i++) buf[i]=bytes[i%3];
    }
    if (tag) {
        for (size_t i=0;i+sizeof(u64)<=n;i+=sector) {
            u64 address=pos+i;
            memcpy(buf+i,&address,sizeof address);
        }
    }
}

static int surfaceWithTags(int fd, u64 size, const SurfaceProfile *profile, int detectFakes)
{
    static unsigned char readback[BLOCK];
    unsigned sector=512;
    struct stat st;
    if (fstat(fd,&st)) return 2;
    if (S_ISBLK(st.st_mode) && ioctl(fd,BLKSSZGET,&sector)) return 2;
    if (sector<512 || BLOCK%sector || size%sector) return 2;
    int passes=profile->passes;
    int phases = passes * 2, phase = 0;
    for (int pass = 0; pass < passes; pass++) {
        for (int write = 0; write < 2; write++, phase++) {
            for (u64 pos=0;pos<size;pos+=BLOCK) {
                if (cancelled()) return 9;
                size_t n=size-pos<BLOCK ? size-pos : BLOCK;
                pattern(pos,n,profile->values[pass],detectFakes && pass==0,sector);
                if (!write) {
                    if (pwrite(fd,buf,n,pos)!=(ssize_t)n) return 4;
                } else {
                    ssize_t got=pread(fd,readback,n,pos);
                    size_t valid=got>0?(size_t)got:0;
                    if (valid!=n || memcmp(buf,readback,n)) {
                        size_t offset=0;
                        while (offset<valid && buf[offset]==readback[offset]) ++offset;
                        fprintf(stderr,"LBA %llu (%u bytes/sector), byte %llu, pass %d: %s\n",
                            (pos+offset)/sector,sector,pos+offset,pass+1,
                            got<0?strerror(errno):offset==valid?"short read":"data mismatch");
                        return 10;
                    }
                }
                double done = phase + (double)(pos + n) / (double)size;
                int pct = (int)(100.0 * done / phases);
                if (pct > 99) pct = 99;
                printf("%d\n", -(pct + 1));
                if (fflush(stdout)) return 9;
            }
            if (!write && fsync(fd)) return 4;
            posix_fadvise(fd,0,size,POSIX_FADV_DONTNEED);
        }
    }
    return 0;
}

#ifdef TEST
static int surface(int fd,u64 size,const SurfaceProfile *profile)
{
    return surfaceWithTags(fd,size,profile,1);
}
#endif

static int readCommand(char *cmd, size_t size)
{
    size_t length = 0;
    for (;;) {
        char c;
        ssize_t got = read(STDIN_FILENO, &c, 1);
        if (got < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (got == 0) return length ? -1 : 0;
        if (c == '\n') break;
        if (!c || length + 1 >= size) return -1;
        cmd[length++] = c;
    }
    cmd[length] = 0;
    while (length && (cmd[length-1] == '\r' || cmd[length-1] == ' '))
        cmd[--length] = 0;
    return (int)length;
}

#ifndef TEST
static int openCallerImage(const char *path);
#endif

static int writePrepared(const char *cmd, const char *path, int fd, u64 capacity, unsigned sector)
{
    int quick = !strncmp(cmd,"quick",5);
    if (!quick && strncmp(cmd,"write",5)) return 9;
    const SurfaceProfile *profile=NULL;
    if (cmd[5]) {
        if (strncmp(cmd+5," check ",7)) return 9;
        profile=profileFor(cmd+12);
        if (!profile) return 9;
    }
#ifdef TEST
    int src=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
#else
    int src=openCallerImage(path);
#endif
    if (src<0) {
        fprintf(stderr,"open %s: %s\n",path,strerror(errno));
        return 3;
    }
    struct stat image;
    int rc=0;
    if (fstat(src,&image) || !S_ISREG(image.st_mode) ||
        image.st_size<=0 || (u64)image.st_size>capacity) rc=2;
    if (!rc && profile) rc=surfaceWithTags(fd,capacity,profile,cmd[12]!='~');
    if (!rc) rc=transfer(src,fd,image.st_size,capacity,sector,quick);
    close(src);
    return rc;
}

#ifndef TEST
#include "direct-iso.h"
#include "direct-persistence.h"
#include "direct-portable.h"
#endif
#include "maintenance.h"
#ifndef TEST
int main(int argc, char **argv)
{
    signal(SIGPIPE,SIG_IGN);
    signal(SIGTERM,SIG_DFL);
    int advisory=argc>1 && !strcmp(argv[1],"--flock");
    if (advisory) { --argc; ++argv; }
    Disk disk;
    struct stat st;
    u64 seq, capacity;
    unsigned sector;
    int session = argc == 6 && !strcmp(argv[4], "session");
    if (!((argc == 5 || (argc == 6 && !strcmp(argv[4], "check"))) || session) ||
        !inspect_full(argv[1],&disk,1)) return 2;
    char identity[64];
    diskIdentity(&disk,identity);
    if (strcmp(identity,argv[2])) return 2;
    int backup=!session && !strcmp(argv[4],"backup");
    int check=!session && !strcmp(argv[4],"check");
    int quick=!session && !strcmp(argv[4],"quick");
    if (!session && !backup && !check && !quick && strcmp(argv[4],"write")) return 2;
    if (session) {
        if ((u64)disk.size != strtoull(argv[3],NULL,10)) return 2;
    } else {
        if (fstat(0,&st) || !S_ISREG(st.st_mode)) return 2;
        if (quick && (u64)st.st_size!=disk.size) return 2;
        if (backup ? (st.st_size!=0 || (fcntl(0,F_GETFL)&O_ACCMODE)!=O_RDWR) :
            (st.st_size<=0 || (u64)st.st_size!=strtoull(argv[3],NULL,10) ||
             (u64)st.st_size>disk.size)) return 2;
    }
    const SurfaceProfile *profile=check ? profileFor(argc==6 ? argv[5] : "1") : NULL;
    if (check && !profile) return 2;
    if (cancelled()) return 9;
    if (!backup && !unmountParts(&disk)) return 7;
    if (cancelled()) return 9;
    if (!sameDisk(&disk)) return 2;
    int fd=open(disk.path,(backup?O_RDONLY:O_RDWR)|O_EXCL|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 7;
    // Coordinate with udev while holding the original whole-disk descriptor.
    // Never relax the kernel's exclusive open or the identity checks.
    if (!lockDisk(fd,advisory)) {
        perror("flock");
        close(fd);
        return 7;
    }
    if (ioctl(fd,BLKGETDISKSEQ,&seq) || seq!=disk.seq ||
        ioctl(fd,BLKGETSIZE64,&capacity) || capacity!=disk.size ||
        ioctl(fd,BLKSSZGET,&sector) || sector!=disk.sector) {
        close(fd);
        return 2;
    }
    if (session) {
        printf("READY\n");
        if (fflush(stdout)) { close(fd); return 9; }
        char cmd[96];
        if (readCommand(cmd, sizeof cmd) <= 0) { close(fd); return 9; }
        if (!strncmp(cmd,"iso ",4) || !strncmp(cmd,"live ",5)) return directIso(cmd,&disk,fd,argv[5]);
        if (!strncmp(cmd,"persist ",8)) return directPersistence(cmd,argv[5],&disk,fd);
        if (!strncmp(cmd,"portable ",9)) return directPortable(&disk,fd,argv[5],cmd+9);
        int rc;
        if (!strcmp(cmd,"reset-usb")) {
            rc=resetSelectedUsb(&disk);
            close(fd);
            return rc;
        }
        if (!strcmp(cmd,"zero") || !strcmp(cmd,"zero-fast"))
            rc=zeroVolume(fd,capacity,!strcmp(cmd,"zero-fast"),&disk);
        else if (!strcmp(cmd,"toggle-esp")) rc=toggleEsp(fd,&disk);
        else rc=writePrepared(cmd,argv[5],fd,capacity,sector);
        if (!rc && ioctl(fd,BLKRRPART)) rc=8;
        if (close(fd) && !rc) rc = 4;
        return finishWrite(&disk,rc);
    }
    int rc=check ? surfaceWithTags(fd,capacity,profile,argc!=6 || argv[5][0]!='~') : 0;
    if (!rc && backup) rc=transfer(fd,0,capacity,capacity,sector,0);
    if (!rc && !backup) {
        rc=transfer(0,fd,st.st_size,capacity,sector,quick);
        if (!rc && ioctl(fd,BLKRRPART)) rc=8;
    }
    if (close(fd) && !rc) rc=4;
    return backup?rc:finishWrite(&disk,rc);
}
#endif
