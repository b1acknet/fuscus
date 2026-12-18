// SPDX-License-Identifier: GPL-3.0-or-later
// Linux adaptation of src/rufus.c, © 2011-2025 Pete Batard.
// Included by media.h in namespace Media.
struct ClusterSizes {
    quint32 allowed=0, preferred=0;
};

// SetFileSystemAndClusterSize / SetClusterSizes. Each allowed bit is a size in bytes.
inline ClusterSizes clusterSizes(const QString &fs, Size size, unsigned sector)
{
    constexpr Size KB=1024, GB=1024*MiB, TB=1024*GB;
    constexpr float threshold=1.011f; // FAT32_CLUSTER_THRESHOLD
    ClusterSizes c;
    if (size<8*MiB || size>=256*TB || (sector!=512 && sector!=4096)) return c;
    if (fs=="FAT16" && size<4*GB) {
        c.allowed=0x1E00;
        for (unsigned i=32;i<=4096;i<<=1) {
            if (size<i*MiB) { c.preferred=16*i; break; }
            c.allowed<<=1;
        }
        c.allowed&=0x1FE00;
    } else if (fs=="FAT32" && size>=32*MiB && size<2*TB) {
        c.allowed=0x1F8;
        for (unsigned i=32;i<=32768;i<<=1) {
            if (size*1.f<i*MiB*threshold) { c.preferred=8*i; break; }
            c.allowed<<=1;
        }
        c.allowed&=0x1FE00;
        if (size>=256*MiB && size<32*GB) {
            for (unsigned i=8;i<=32;i<<=1)
                if (size*1.f<i*GB*threshold) { c.preferred=(i/2)*KB; break; }
        }
        if (size>=32*GB) {
            c.allowed&=0x1C000;
            c.preferred=32768;
        }
    } else if (fs=="ReFS" && sector==512 && size>=1024*MiB) {
        return {4096|65536,4096};
    } else if (fs=="NTFS") {
        c.allowed=0x1F000;
        for (unsigned i=16;i<=256;i<<=1)
            if (size<i*TB) { c.preferred=(i/4)*KB; break; }
    } else if (fs=="exFAT") {
        c.allowed=0x03FFFE00;
        c.preferred=size<256*MiB?4096:size<32*GB?32768:131072;
    } else if (fs=="UDF" || (fs.startsWith("ext") && size>=256*MiB)) {
        return {1,1};
    }
    c.allowed&=~(sector-1);
    // mkfs.fat needs enough data clusters after partition and FAT overhead.
    if (fs.startsWith("FAT")) {
        for (unsigned n=512;n<=65536;n<<=1)
            if ((size-3*MiB)/n<(fs=="FAT16"?4085:65525)) c.allowed&=~n;
    }
    if (fs=="exFAT")
        for (unsigned n=sector;n<=32*MiB;n<<=1)
            if (size/n>0xfffffff5LL || size/n<8) c.allowed&=~n;
    if (!(c.preferred&c.allowed)) c.preferred=c.allowed&-c.allowed;
    return c;
}

inline bool biosOnly(Mode mode)
{
    return mode==Isolinux || mode==Syslinux4 || mode==Syslinux6 || mode==FreeDos || mode==MsDos || mode==ReactOS || mode==Grub2 || mode==Grub4Dos;
}

inline bool needsImage(Mode mode)
{
    return mode==Isolinux || mode==Raw || mode==Compressed || mode==Windows || mode==Portable ||
        mode==Uefi || mode==Persistent || mode==Shell;
}

// SetAllowedFileSystems, restricted to formats supported by the Linux writer.
inline QStringList fileSystems(Mode mode, bool gpt, bool largeFile, bool advanced)
{
    QStringList result;
    if (mode==Raw || mode==Compressed) return {};
    if (mode==Persistent) return {"ext4"};
    if (mode==Portable || (mode==Windows && !gpt) || ((mode==Uefi || mode==Windows) && largeFile))
        return {"NTFS"};
    if (mode!=UefiNtfs) result<<"FAT16"<<"FAT32";
    if (mode==Format || mode==Windows || mode==Uefi || mode==UefiNtfs ||
        mode==Grub2 || mode==Grub4Dos || mode==Syslinux6) result<<"NTFS";
    if (mode==Format || mode==UefiNtfs) result<<"exFAT";
    if (mode==Format) result<<"UDF";
    if (mode==Format && gpt && advanced) result<<"ReFS";
    if (advanced && (mode==Format || mode==Grub2)) result<<"ext2"<<"ext3"<<"ext4";
    return result;
}

inline bool bios4k(Mode mode)
{
    return mode==Syslinux4 || mode==Syslinux6 || mode==Isolinux || mode==Grub2;
}

inline bool native4k(Mode mode)
{
    return bios4k(mode) || mode==Format || mode==Windows || mode==Uefi || mode==Shell ||
        mode==Portable || mode==UefiNtfs || mode==Persistent;
}

constexpr Size uefiNtfsEspSize(unsigned sector)
{
    return sector==4096?320*MiB:MiB;
}
