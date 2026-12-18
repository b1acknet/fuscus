// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <limits.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <linux/fs.h>

typedef unsigned long long u64;
typedef struct {
    char path[64], model[128];
    u64 seq, size;
    unsigned sector;
} Disk;

// Bind every writer invocation to the geometry shown before authorization.
// The largest possible identifier occupies 52 characters plus the NUL.
static inline void diskIdentity(const Disk *disk,char identity[64])
{
    snprintf(identity,64,"%llu:%llu:%u",disk->seq,disk->size,disk->sector);
}

static int field(const char *name, const char *key, char *buf, int len)
{
    char path[160];
    snprintf(path, sizeof path, "/sys/block/%s/%s", name, key);
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    int ok = fgets(buf, len, f) != NULL;
    fclose(f);
    if (ok) buf[strcspn(buf, "\n")] = 0;
    return ok;
}

static u64 number(const char *name, const char *key)
{
    char s[64];
    return field(name, key, s, sizeof s) ? strtoull(s, NULL, 10) : 0;
}

static int inspect_full(const char *name, Disk *d, int include_hdd)
{
    char path[96], resolved[PATH_MAX], ro[8], model[128];
    if (strncmp(name,"sd",2) || !name[2] || strlen(name)>24 ||
        name[2+strspn(name+2, "abcdefghijklmnopqrstuvwxyz")]) return 0;
    snprintf(path, sizeof path, "/sys/block/%s", name);
    if (!realpath(path, resolved) || !strstr(resolved, "/usb") ||
        !field(name, "ro", ro, sizeof ro) || strcmp(ro,"0")) return 0;
    u64 removable = number(name, "removable");
    if (!removable && !include_hdd) return 0;
    snprintf(d->path, sizeof d->path, "/dev/%s", name);
    d->seq = number(name, "diskseq");
    d->size = number(name, "size") * 512;
    d->sector = number(name, "queue/logical_block_size");
    if (!field(name, "device/model", model, sizeof model)) {
        /* Some USB bridges only expose a generic model. */
        if (!field(name, "device/product", model, sizeof model)) return 0;
    }
    memcpy(d->model, model, sizeof d->model);
    return d->seq && d->size && d->sector;
}

static inline int inspect(const char *name, Disk *d)
{
    return inspect_full(name, d, 0);
}
