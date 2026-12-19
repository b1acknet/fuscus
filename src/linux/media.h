// SPDX-License-Identifier: GPL-3.0-or-later
// Build regular images as the desktop user. No mounts or privileged parsers.
#pragma once
#include <QtCore>
#include <algorithm>
#include <array>
#include <functional>
#include <QTimeZone>
#include <QCryptographicHash>
#include <QDirIterator>
#include <cmath>
#include <memory>
#include <limits>
#include <archive.h>
#include <archive_entry.h>
#include <libfwnt.h>
#include <openssl/pkcs7.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/ts.h>
#include <QtEndian>
#include <unistd.h>
#include "large-fat.h"
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <linux/falloc.h>
#include <errno.h>

namespace Media {
inline constexpr char version[]="4.17+b1ack+2026.12.19.1";
using Size = qint64;
inline std::atomic_bool cancelled{false};
constexpr Size MiB = 1048576;
enum Mode { Raw, Format, Windows, FreeDos, Uefi, Persistent, Shell, Compressed, Portable,
    MsDos, ReactOS, Grub2, Grub4Dos, UefiNtfs, Syslinux4, Syslinux6, Isolinux, Zero, FastZero, ToggleEsp, ResetUsb };
inline bool maintenance(Mode m) { return m==Zero || m==FastZero || m==ToggleEsp || m==ResetUsb; }
#include "choices.h"
#include "mbr4k.h"
struct Plan {
    Mode mode = Raw;
    QString input, extraZip, isoLabel, isolinuxConfig, fs = "FAT32", label = "FUSCUS", assets = "/usr/share/fuscus";
    Size size = 0, persistence = 0;
    bool casper=false, winPe=false, dualWindows=false, iso9660=true, portableBiosOnly=false;
    bool rufusMbr=false,largeFat=false,ntfsCompress=false,ntfsIndex=false;
    bool allowUnsignedFfu=false,stageDisk=false;
    int ffuStore=0;
    QString ffuBase,ffuPe;
    QByteArray casperLabel;
    bool extractLive=false, requireGrub=false;
    bool extractedPersistence() const { return mode==Persistent && (extractLive || sector==4096); }
    // The privileged writer uses only system tools, never the user's AppDir.
    QStringList directTools() const
    {
        QStringList tools;
        if (stageDisk) return tools;
        if (mode==Persistent) tools<<"/usr/sbin/sfdisk"<<"/usr/sbin/mkfs.ext4";
        if (!(mode==Uefi || mode==Windows || mode==Isolinux || extractedPersistence() ||
              mode==Shell || mode==UefiNtfs)) return tools;
        if (sector!=512 && !(sector==4096 && (gpt || mode==Uefi || mode==Shell || (mode==Isolinux && isoSyslinux>0)))) return tools;
        if (fs=="exFAT" && (mode!=UefiNtfs || !QFileInfo("/usr/sbin/mkfs.exfat").isExecutable()))
            return tools; // standalone mode can still use the staged image
        if (fs!="NTFS" && fs!="exFAT" && !fs.startsWith("FAT")) return tools;
        if (mode!=Persistent) tools<<"/usr/sbin/sfdisk";
        if (fs.startsWith("FAT") || sector==4096) tools<<"/usr/sbin/mkfs.fat";
        if (fs=="NTFS") tools<<"/usr/sbin/mkfs.ntfs";
        if (fs=="exFAT") tools<<"/usr/sbin/mkfs.exfat";
        if (mode==Isolinux && isoSyslinux<0) tools<<"/usr/bin/syslinux";
        return tools;
    }
    QMap<QString,QByteArray> efiFiles;
    unsigned sector=512;
    bool gpt = true, autorun = true, requirements = false, privacy = false;
    int cluster = 0, index = 1, isoSyslinux=4;
    bool quick=true, superFloppy=false;
    bool joliet=true, rockRidge=true, preserveIsoTimes=false;
    QString surfaceProfile;
    bool offline=false, regional=false, noEncryption=false;
    bool oldBios=false, uefiValidation=false;
    // Windows User Experience options (see UNATTEND_* in rufus.h)
    bool silent=false, qol=false, ms2023=false, skuSiPolicy=false, sMode=false;
    bool offlineDrives=false, windowsToGo=false, win11=false;
    int major=0, build=0, edition=1;
    QString username, uiLanguage="en-US", portableToken;
    QString arch="amd64";
    bool customize() const {
        return requirements || privacy || offline || regional || noEncryption ||
            offlineDrives || silent || qol || ms2023 || skuSiPolicy || sMode || !username.isEmpty();
    }
    bool winPePass() const { return requirements || silent; }
};
inline quint64 le64(const QByteArray &b, int pos)
{
    quint64 v=0;
    for (int i=0;i<8 && pos+i<b.size();i++) v|=quint64(quint8(b.at(pos+i)))<<(8*i);
    return v;
}
inline quint32 le32(const QByteArray &b, int pos)
{
    quint32 v=0;
    for (int i=0;i<4 && pos+i<b.size();i++) v|=quint32(quint8(b.at(pos+i)))<<(8*i);
    return v;
}
inline quint16 le16(const QByteArray &b, int pos)
{
    return quint16(quint8(b.at(pos)))|(quint16(quint8(b.at(pos+1)))<<8);
}

struct WimImage {
    int index=0, major=0, minor=0, build=0, revision=0, architecture=-1;
    QString name, display, description, language;
};
struct WindowsInfo {
    int major=0, minor=0, build=0, revision=0;
    QString uiLanguage="en-US", portableArch;
    QStringList editions;
    QList<int> editionIndexes;
    bool valid() const { return major!=0 && build!=0; }
};

#include "udf-sparing.h"

// Minimal UDF reader (ECMA-167) for ISO images whose files live only in UDF.
inline bool udfExtents(const QString &isoPath, const QString &relative,
                       QList<QPair<qint64,qint64>> &extents, qint64 *totalSize=nullptr)
{
    QFile f(isoPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    auto readAt=[&](qint64 off, qint64 len) {
        QByteArray b;
        if (off<0 || len<0 || len>64*MiB || !f.seek(off)) return b;
        b=f.read(len);
        return b;
    };
    auto readBlock=[&](quint64 sector) { return readAt(qint64(sector)*2048,2048); };
    auto tagId=[](const QByteArray &b) { return b.size()>=16 ? int(le16(b,0)) : -1; };
    QMap<quint16,quint32> partStart,partLength;
    QList<quint16> mapRefs;
    QMap<int,UdfSparing> sparing;
    int metadataRef=-1,virtualRef=-1;
    quint16 vatRevision=0;
    QByteArray vat;
    // Map logical byte offsets to bounded runs in the metadata file.
    QMap<qint64,QPair<qint64,qint64>> metadata;
    auto phys=[&](quint16 partRef,quint32 lbn,quint32 length=2048,
                  qint64 *available=nullptr) -> qint64 {
        if (partRef>=mapRefs.size()) return -1;
        if (partRef==virtualRef) {
            if (lbn>=quint64(vat.size()/4)) return -1;
            const auto origin=le32(vat,int(lbn*4));
            if (origin==0xffffffffu) return -1;
            quint32 count=1;
            while (quint64(count)*2048<length && lbn+count<quint64(vat.size()/4)) {
                if (origin>=0xffffffffu-count || le32(vat,int((lbn+count)*4))!=origin+count) break;
                ++count;
            }
            if (quint64(count)*2048<length) {
                if (!available) return -1;
                length=count*2048;
            }
            lbn=origin;
        }
        if (partRef==metadataRef) {
            const qint64 logical=qint64(lbn)*2048;
            auto it=metadata.upperBound(logical);
            if (it==metadata.begin()) return -1;
            --it;
            const auto delta=logical-it.key();
            const auto remaining=it.value().second-delta;
            if (remaining<=0 || (!available && length>remaining)) return -1;
            if (available) *available=qMin<qint64>(remaining,length);
            return it.value().first+delta;
        }
        const auto partition=mapRefs.at(partRef);
        const auto sectors=partLength.value(partition);
        if (lbn>=sectors || length>quint64(sectors-lbn)*2048) return -1;
        qint64 off=(qint64(partStart.value(partition))+lbn)*2048;
        const auto sp=sparing.constFind(partRef);
        if (sp!=sparing.cend()) {
            const auto start=lbn-lbn%sp->packet;
            const auto remap=sp->replacements.lowerBound(start);
            if (remap!=sp->replacements.cend()) {
                const bool moved=remap.key()==start;
                if (moved) off=(qint64(remap.value())+lbn-start)*2048;
                const auto end=moved?qint64(start)+sp->packet:qint64(remap.key());
                const auto run=(end-lbn)*2048;
                if (!available && length>run) return -1;
                if (length>run) length=quint32(run);
            }
        }
        if (length>f.size()-off) return -1;
        if (available) *available=length;
        return off;
    };
    // ECMA-167 part 4. Both FE and EFE can carry inline data, short
    // descriptors (relative to the ICB partition), or long descriptors.
    using Spans=QList<QPair<qint64,qint64>>;
    auto allocations=[&](const QByteArray &fe,quint16 part,quint32 lbn,Spans &spans) {
        const int base=tagId(fe)==266?216:tagId(fe)==261?176:0;
        if (!base || fe.size()!=2048) return false;
        const quint64 length=le64(fe,56);
        if (length>quint64(f.size())) return false;
        const auto ea=le32(fe,base-8), bytes=le32(fe,base-4);
        if (ea>2048u-base || bytes>2048u-base-ea) return false;
        const int kind=le16(fe,34)&7;
        const int first=base+ea;
        if (kind==3) {
            const auto off=phys(part,lbn);
            if (off<0 || !length || length>bytes) return false;
            spans.append({off+first,qint64(length)});
            return true;
        }
        if (kind>1) return false;
        const int stride=kind?16:8;
        QByteArray list=fe.mid(first,bytes);
        quint64 left=length;
        for (int depth=0;depth<64 && left;++depth) {
            if (list.size()%stride || cancelled) return false;
            QByteArray next;
            for (int pos=0;pos<list.size() && left;pos+=stride) {
                const auto raw=le32(list,pos);
                const int type=raw>>30;
                const auto size=raw&0x3fffffff;
                const auto ref=kind?le16(list,pos+8):part;
                const auto block=le32(list,pos+4);
                if (!size) return false;
                if (type==3) {
                    if (pos+stride!=list.size() || size<24 || size>MiB) return false;
                    const auto off=phys(ref,block,size);
                    if (off<0) return false;
                    const auto continuation=readAt(off,size);
                    if (continuation.size()!=size || tagId(continuation)!=258 ||
                        le32(continuation,20)>size-24) return false;
                    next=continuation.mid(24,le32(continuation,20));
                    break;
                }
                if (type) return false;
                for (quint32 used=0;used<size;) {
                    if (spans.size()>=65536 || block>0xffffffffu-used/2048) return false;
                    qint64 run=0;
                    const auto off=phys(ref,block+used/2048,size-used,&run);
                    if (off<0 || !run) return false;
                    const auto take=qMin<quint64>(left,run);
                    if (take) spans.append({off,qint64(take)});
                    left-=take;
                    used+=quint32(run);
                }
            }
            if (next.isEmpty()) break;
            list=next;
        }
        return !left && !spans.isEmpty();
    };
    auto readDirectory=[&](const QByteArray &fe,quint16 part,quint32 lbn,QByteArray &out) {
        Spans spans;
        if (!allocations(fe,part,lbn,spans) || le64(fe,56)>64*MiB || fe.at(27)!=4) return false;
        out.clear();
        for (const auto &span : spans) {
            auto data=readAt(span.first,span.second);
            if (data.size()!=span.second) return false;
            out+=data;
        }
        return true;
    };
    auto readFE=[&](quint32 lbn, quint16 partRef) {
        qint64 off=phys(partRef,lbn);
        if (off<0) return QByteArray();
        return readAt(off,2048);
    };
    quint32 fsdLbn=0,metadataFile=0,metadataMirror=0;
    quint16 fsdPart=0;
    const qint64 last=f.size()/2048-1;
    // Never combine partition numbers from different volume sequences.
    auto readSequence=[&](quint32 location,quint32 length) {
        if (!length || length>MiB || length%2048 || !location ||
            quint64(location)+length/2048>quint64(last+1)) return false;
        partStart.clear();
        partLength.clear();
        mapRefs.clear();
        metadataRef=-1;
        for (quint32 block=0;block<length/2048;++block) {
            if (cancelled) return false;
            const auto b=readBlock(quint64(location)+block);
            if (b.size()!=2048) return false;
            const int id=tagId(b);
            if (id==5) {
                const quint16 number=le16(b,22);
                partStart[number]=le32(b,188);
                partLength[number]=le32(b,192);
            } else if (id==6) {
                if (le32(b,212)!=2048) return false;
                fsdLbn=le32(b,252);
                fsdPart=le16(b,256);
                const auto bytes=le32(b,264);
                if (bytes>2048-440 || le32(b,268)>bytes/6) return false;
                mapRefs.clear();
                sparing.clear();
                virtualRef=-1;
                metadataRef=-1;
                for (quint32 pos=440;pos<440+bytes;) {
                    if (440+bytes-pos<2) return false;
                    const auto size=quint8(b[pos+1]);
                    if (size>440+bytes-pos) return false;
                    if (b[pos]==1 && size==6) {
                        mapRefs.append(le16(b,pos+4));
                    } else if (b[pos]==2 && size==64 && virtualRef<0 &&
                               b.mid(pos+5,23)==QByteArray("*UDF Virtual Partition",23)) {
                        virtualRef=mapRefs.size();
                        vatRevision=le16(b,pos+28);
                        mapRefs.append(le16(b,pos+38));
                    } else if (b[pos]==2 && size==64 &&
                               b.mid(pos+5,23)=="*UDF Sparable Partition") {
                        if (!sparing[mapRefs.size()].load(f,b.mid(pos,size))) return false;
                        mapRefs.append(le16(b,pos+38));
                    } else if (b[pos]==2 && size==64 && metadataRef<0 &&
                               b.mid(pos+5,23)=="*UDF Metadata Partition") {
                        // OSTA UDF 2.60 §2.2.10. Both ICBs live in the
                        // underlying physical partition, not the new map.
                        metadataRef=mapRefs.size();
                        mapRefs.append(le16(b,pos+38));
                        metadataFile=le32(b,pos+40);
                        metadataMirror=le32(b,pos+44);
                    } else return false;
                    pos+=size;
                }
                if (quint32(mapRefs.size())!=le32(b,268)) return false;
            } else if (id==8) break;
        }
        if (fsdPart>=mapRefs.size()) return false;
        for (auto number : mapRefs) if (!partStart.contains(number)) return false;
        return true;
    };
    // OSTA UDF 1.50 and 2.60. The VAT ICB itself is addressed through
    // the underlying physical map, never through the VAT being loaded.
    auto loadVat=[&]() {
        vat.clear();
        if (virtualRef<0) return true;
        if (metadataRef>=0 || (vatRevision!=0x150 && (vatRevision<0x200 || vatRevision>0x260)))
            return false;
        const auto number=mapRefs.at(virtualRef);
        int physical=-1;
        for (int i=0;i<mapRefs.size();++i)
            if (i!=virtualRef && !sparing.contains(i) && mapRefs.at(i)==number) { physical=i; break; }
        if (physical<0) return false;
        const bool old=vatRevision==0x150;
        for (qint64 pos=last;pos>=last-3 && pos>=partStart[number];--pos) {
            const auto relativeBlock=pos-partStart[number];
            if (relativeBlock>=partLength[number]) continue;
            const auto fe=readFE(quint32(relativeBlock),physical);
            if (fe.size()!=2048 || (tagId(fe)!=261 && tagId(fe)!=266) ||
                quint8(fe[27])!=(old?0:248)) continue;
            Spans spans;
            if (le64(fe,56)>64*MiB || !allocations(fe,physical,quint32(relativeBlock),spans)) return false;
            QByteArray data;
            for (const auto &span : spans) {
                if (cancelled) return false;
                const auto bytes=readAt(span.first,span.second);
                if (bytes.size()!=span.second) return false;
                data+=bytes;
            }
            if (old) {
                if (data.size()<40 || data.mid(data.size()-35,23)!=QByteArray("*UDF Virtual Alloc Tbl",23))
                    return false;
                data.chop(36);
            } else {
                if (data.size()<156 || le16(data,0)!=152+le16(data,2) || le16(data,0)>data.size()-4)
                    return false;
                data.remove(0,le16(data,0));
            }
            if (data.size()%4) return false;
            vat=std::move(data);
            return true;
        }
        return false;
    };
    bool missing=false;
    auto lookup=[&](bool mirror) {
        metadata.clear();
        if (metadataRef>=0) {
            const auto number=mapRefs.at(metadataRef);
            int physical=-1;
            for (int i=0;i<mapRefs.size();++i)
                if (i!=metadataRef && mapRefs.at(i)==number) { physical=i; break; }
            const auto block=mirror?metadataMirror:metadataFile;
            if (physical<0 || block==0xffffffffu) return false;
            const auto fe=readFE(block,physical);
            Spans runs;
            // Metadata and mirror files use short allocation descriptors.
            // Reject holes and recursive maps instead of guessing an address.
            if (fe.size()!=2048 || quint8(fe.at(27))!=(mirror?251:250) ||
                (le16(fe,34)&7) || !allocations(fe,physical,block,runs)) return false;
            qint64 logical=0;
            for (const auto &run : runs) {
                if (run.second%2048) return false;
                metadata.insert(logical,run);
                logical+=run.second;
            }
        }
        const auto fsd=readFE(fsdLbn,fsdPart);
        if (fsd.size()!=2048 || tagId(fsd)!=256) return false;
        quint32 rootLbn=le32(fsd,404), rootPart=le16(fsd,408);
        QByteArray root=readFE(rootLbn,rootPart);
        QByteArray dirData;
        if (!readDirectory(root,rootPart,rootLbn,dirData)) return false;
        const QStringList parts=relative.split('/',Qt::SkipEmptyParts);
        for (int ci=0; ci<parts.size(); ci++) {
            bool found=false;
            for (int pos=0; pos+38<=dirData.size();) {
                if (cancelled || tagId(dirData.mid(pos,16))!=257) return false;
                quint8 fc=quint8(dirData.at(pos+18));
                int nameLen=quint8(dirData.at(pos+19));
                quint32 icbLbn=le32(dirData,pos+24);
                quint16 icbPart=le16(dirData,pos+28);
                int implLen=le16(dirData,pos+36);
                int nameOff=pos+38+implLen;
                if (nameOff+nameLen>dirData.size()) return false;
                QByteArray raw=dirData.mid(nameOff,nameLen);
                QString name;
                if (raw.size()>=1 && quint8(raw.at(0))==0x10) {
                    // OSTA CS0 16-bit characters are stored big-endian.
                    for (int i=1; i+1<raw.size(); i+=2)
                        name.append(QChar((quint16(quint8(raw.at(i)))<<8)|quint8(raw.at(i+1))));
                } else if (raw.size()>=1 && quint8(raw.at(0))==8)
                    name=QString::fromLatin1(raw.mid(1));
                else
                    name=QString::fromLatin1(raw);
                name=name.section(QChar(0),0,0);
                int total=(38+implLen+nameLen+3)&~3;
                if (name.isEmpty() || (fc&0x0c)) { pos+=total; continue; }
                if (name.compare(parts.at(ci),Qt::CaseInsensitive)==0) {
                    QByteArray fe=readFE(icbLbn,icbPart);
                    if (ci==parts.size()-1) {
                        Spans spans;
                        if ((fc&2) || !allocations(fe,icbPart,icbLbn,spans) || fe.at(27)!=5) return false;
                        if (totalSize) *totalSize=qint64(le64(fe,56));
                        extents=spans;
                        return true;
                    }
                    if (!(fc & 2)) return false;
                    dirData.clear();
                    if (!readDirectory(fe,icbPart,icbLbn,dirData)) return false;
                    found=true;
                    break;
                }
                pos+=total;
            }
            if (!found) {
                // An older mirror must not resurrect a deleted name.
                missing=true;
                return false;
            }
        }
        return false;
    };
    for (auto sector : {qint64(256),last-256,last}) {
        if (sector<0 || sector>0xffffffffLL || cancelled) continue;
        const auto anchor=readBlock(sector);
        if (anchor.size()!=2048 || tagId(anchor)!=2) continue;
        for (int offset : {16,24}) {
            if (!readSequence(le32(anchor,offset+4),le32(anchor,offset)) || !loadVat()) continue;
            // Retry the complete path. Never combine runs from two copies.
            if (lookup(false)) return true;
            if (missing || cancelled) return false;
            if (metadataRef>=0 && metadataFile!=metadataMirror && lookup(true)) return true;
            if (missing || cancelled) return false;
        }
    }
    return false;
}

inline bool isoDescriptorExtents(const QString &isoPath,const QString &relative,
    QList<QPair<qint64,qint64>> &extents,qint64 *totalSize,bool preferJoliet)
{
    QFile f(isoPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    QByteArray pvd;
    bool joliet=false;
    for (int i=16;i<64;++i) {
        if (!f.seek(i*2048)) return false;
        const auto descriptor=f.read(2048);
        if (descriptor.size()!=2048) break;
        if (descriptor.mid(1,5)!="CD001") continue;
        const auto type=quint8(descriptor[0]);
        if (type==255) break;
        if (type==1 && pvd.isEmpty()) pvd=descriptor;
        if (preferJoliet && type==2 && descriptor.mid(88,2)=="%/" && QByteArray("@CE").contains(descriptor[90])) {
            pvd=descriptor;
            joliet=true;
            break;
        }
    }
    if (pvd.isEmpty()) return false;
    const int block=le16(pvd,128);
    if (block<512 || block>4096 || (block&(block-1))) return false;
    auto readDir=[&](quint32 lba, quint32 size, QByteArray &data) {
        qint64 off=qint64(lba)*block;
        if (size>32*MiB || !f.seek(off)) return false;
        data=f.read(size);
        return data.size()==int(size);
    };
    auto entry=[&](const QByteArray &data, int pos, quint32 &lba, quint32 &size,
                   quint8 &flags, QString &name, int &len) {
        len=quint8(data.at(pos));
        if (len<34 || pos+len>data.size()) return false;
        lba=le32(data,pos+2); size=le32(data,pos+10); flags=quint8(data.at(pos+25));
        int nlen=quint8(data.at(pos+32));
        if (33+nlen>len) return false;
        QByteArray raw=data.mid(pos+33,nlen);
        if (joliet && nlen>1) {
            if (nlen%2) return false;
            for (int i=0;i<nlen;i+=2) name+=QChar(qFromBigEndian<quint16>(raw.constData()+i));
        } else name=QString::fromLatin1(raw);
        name=name.section(';',0,0);
        while (name.endsWith('.')) name.chop(1);
        const auto extended=quint8(data.at(pos+1));
        if (lba>0xffffffffu-extended || data.at(pos+26) || data.at(pos+27)) return false;
        lba+=extended;
        return true;
    };
    QByteArray root=pvd.mid(156,34);
    if (root.size()<34) return false;
    quint32 curLba=le32(root,2), curSize=le32(root,10);
    if (curLba>0xffffffffu-quint8(root[1])) return false;
    curLba+=quint8(root[1]);
    const QStringList parts=relative.split('/',Qt::SkipEmptyParts);
    for (int ci=0; ci<parts.size(); ci++) {
        QByteArray dir;
        if (!readDir(curLba,curSize,dir)) return false;
        bool found=false;
        for (int pos=0; pos+34<=dir.size();) {
            int len=quint8(dir.at(pos));
            if (!len) { pos=(pos/2048+1)*2048; continue; }
            quint32 lba=0,size=0; quint8 flags=0; QString name; int recLen=0;
            if (!entry(dir,pos,lba,size,flags,name,recLen)) break;
            if (name.compare(parts.at(ci),Qt::CaseInsensitive)==0 && name!="\x00" && name!="\x01") {
                if (ci==parts.size()-1) {
                    if (flags & 2) return false;
                    // Collect all extents of a multi-extent file.
                    extents.clear();
                    qint64 total=0;
                    bool complete=false;
                    for (int p2=pos; p2+34<=dir.size();) {
                        int l2=quint8(dir.at(p2));
                        if (!l2) { p2=(p2/2048+1)*2048; continue; }
                        quint32 la=0,sz=0; quint8 fl=0; QString nm; int rl=0;
                        if (!entry(dir,p2,la,sz,fl,nm,rl)) break;
                        if (nm.compare(parts.at(ci),Qt::CaseInsensitive)==0 && !(fl & 2)) {
                            if (qint64(la)*block+sz>f.size()) return false;
                            extents.append({qint64(la)*block,sz}); total+=sz;
                            if (!(fl & 0x80)) { complete=true; break; }
                        }
                        p2+=rl;
                    }
                    if (totalSize) *totalSize=total;
                    return complete && !extents.isEmpty();
                }
                if (!(flags & 2)) return false;
                curLba=lba; curSize=size; found=true;
                break;
            }
            pos+=len;
        }
        if (!found) return false;
    }
    return false;
}
inline bool iso9660Extents(const QString &isoPath,const QString &relative,
    QList<QPair<qint64,qint64>> &extents,qint64 *totalSize=nullptr)
{
    return isoDescriptorExtents(isoPath,relative,extents,totalSize,true) ||
        isoDescriptorExtents(isoPath,relative,extents,totalSize,false);
}
inline bool isoExtents(const QString &isoPath, const QString &relative,
                       QList<QPair<qint64,qint64>> &extents, qint64 *totalSize=nullptr)
{
    if (iso9660Extents(isoPath,relative,extents,totalSize)) return true;
    extents.clear();
    return udfExtents(isoPath,relative,extents,totalSize);
}
inline bool isoRead(const QString &isoPath, const QList<QPair<qint64,qint64>> &extents,
                    qint64 offset, qint64 length, QByteArray &out)
{
    QFile f(isoPath);
    if (!f.open(QIODevice::ReadOnly)) return false;
    if (offset<0 || length<0 || length>std::numeric_limits<int>::max() ||
        offset>std::numeric_limits<qint64>::max()-length) return false;
    out.clear(); out.reserve(int(length));
    qint64 pos=0;
    for (const auto &e : extents) {
        qint64 end=pos+e.second;
        if (offset+length<=pos) break;
        if (offset<end) {
            qint64 start=qMax(offset,pos)-pos;
            qint64 take=qMin<qint64>(e.second-start,length-out.size());
            if (take<=0) continue;
            if (!f.seek(e.first+start)) return false;
            QByteArray chunk=f.read(take);
            if (chunk.size()!=take) return false;
            out.append(chunk);
        }
        pos=end;
    }
    return out.size()==length;
}

#include "revocation.h"

// GetGrubFs (src/iso.c). Bound the module name scan to the EFI file.
inline QSet<QByteArray> grubFileSystems(const QByteArray &efi)
{
    QSet<QByteArray> result;
    const QByteArray marker("fshelp\0",7);
    for (qsizetype pos=0;(pos=efi.indexOf(marker,pos))>=0;) {
        pos+=marker.size();
        const auto name=efi.mid(pos,12);
        const auto end=name.indexOf('\0');
        if (end>0) result.insert(name.left(end).toLower());
    }
    return result;
}

inline QSet<QByteArray> isoGrubModules(const QString &iso,const QByteArray &listing,
    const QMap<QString,QByteArray> &embedded)
{
    QSet<QByteArray> modules;
    for (const auto &arch : {"x64","ia32","aa64","arm","riscv64","loongarch64"}) {
        const QByteArray path=QByteArray("efi/boot/grub")+arch+".efi";
        if (!listing.contains(" "+path)) {
            modules.unite(grubFileSystems(embedded.value(QString::fromLatin1(path))));
            continue;
        }
        QList<QPair<qint64,qint64>> spans;
        qint64 size=0;
        QByteArray data;
        if (isoExtents(iso,QString::fromLatin1(path),spans,&size) && size>0 &&
            size<=32*MiB && isoRead(iso,spans,0,size,data))
            modules.unite(grubFileSystems(data));
    }
    return modules;
}

inline void parseWimXml(const QByteArray &raw, QList<WimImage> &images)
{
    QByteArray xml=raw;
    QString text;
    if (xml.startsWith("\xff\xfe") || xml.startsWith(QByteArray("<\0",2)))
        text=QString::fromUtf16(reinterpret_cast<const char16_t*>(xml.constData()+(xml.startsWith("\xff\xfe")?2:0)),
                                (xml.size()-(xml.startsWith("\xff\xfe")?2:0))/2);
    else
        text=QString::fromUtf8(xml);
    QXmlStreamReader r(text);
    std::function<void(QXmlStreamReader&,WimImage&,QString)> readFields;
    readFields=[&](QXmlStreamReader &r, WimImage &img, QString container) {
        while (!r.atEnd()) {
            r.readNext();
            if (r.isEndElement() && r.name()==container) return;
            if (!r.isStartElement()) continue;
            auto name=r.name();
            if (container==u"VERSION") {
                int v=r.readElementText().toInt();
                if (name==u"MAJOR") img.major=v;
                else if (name==u"MINOR") img.minor=v;
                else if (name==u"BUILD") img.build=v;
                else if (name==u"SPBUILD") img.revision=v;
            } else if (container==u"LANGUAGES") {
                if (name==u"DEFAULT" || (name==u"LANGUAGE" && img.language.isEmpty())) img.language=r.readElementText();
                else r.skipCurrentElement();
            } else if (container==u"WINDOWS") {
                if (name==u"ARCH") {
                    bool valid=false;
                    const int architecture=r.readElementText().toInt(&valid);
                    if (valid) img.architecture=architecture;
                }
                else if (name==u"VERSION") readFields(r,img,"VERSION");
                else if (name==u"LANGUAGES") readFields(r,img,"LANGUAGES");
                else r.skipCurrentElement();
            } else if (container==u"IMAGE") {
                if (name==u"WINDOWS") readFields(r,img,"WINDOWS");
                else if (name==u"LANGUAGES") readFields(r,img,"LANGUAGES");
                else if (name==u"DISPLAYNAME") img.display=r.readElementText();
                else if (name==u"DESCRIPTION") img.description=r.readElementText();
                else if (name==u"NAME") img.name=r.readElementText();
                else r.skipCurrentElement();
            }
        }
    };
    while (!r.atEnd()) {
        r.readNext();
        if (r.isStartElement() && r.name()==u"IMAGE") {
            WimImage img;
            img.index=r.attributes().value("INDEX").toInt();
            readFields(r,img,"IMAGE");
            images.append(img);
        }
    }
}
// src/wimlib/wimlib/header.h, wim_header_disk::boot_idx.
inline quint32 wimBootIndex(const QByteArray &header)
{
    const auto index=le32(header,0x78);
    return index<=le32(header,0x2c)?index:0;
}

inline QList<WimImage> wimImages(const QString &isoPath, const QString &relative,quint32 *bootIndex=nullptr)
{
    QList<WimImage> images;
    QList<QPair<qint64,qint64>> extents;
    qint64 total=0;
    if (!isoExtents(isoPath,relative,extents,&total)) return images;
    QByteArray head;
    static const QByteArray wimMagic("MSWIM\0\0\0",8);
    if (!isoRead(isoPath,extents,0,208,head) || head.size()<208 || head.left(8)!=wimMagic)
        return images;
    quint64 xmlSize=le64(head,72)&0x00FFFFFFFFFFFFFFULL;
    quint64 xmlOff=le64(head,80);
    if (!xmlSize || xmlSize>32*MiB || xmlOff>quint64(total) || xmlSize>quint64(total)-xmlOff) return images;
    QByteArray xml;
    if (!isoRead(isoPath,extents,qint64(xmlOff),qint64(xmlSize),xml)) return images;
    parseWimXml(xml,images);
    if (bootIndex) *bootIndex=wimBootIndex(head);
    return images;
}
inline QList<WimImage> wimImagesFile(const QString &path,quint32 &bootIndex)
{
    QList<WimImage> images;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) return images;
    QByteArray head=f.read(208);
    static const QByteArray wimMagic("MSWIM\0\0\0",8);
    if (head.size()<208 || head.left(8)!=wimMagic) return images;
    quint64 xmlSize=le64(head,72)&0x00FFFFFFFFFFFFFFULL;
    quint64 xmlOff=le64(head,80);
    if (!xmlSize || xmlSize>32*MiB || xmlOff>quint64(f.size()) || xmlSize>quint64(f.size())-xmlOff) return images;
    if (!f.seek(qint64(xmlOff))) return images;
    QByteArray xml=f.read(qint64(xmlSize));
    if (xml.size()!=int(xmlSize)) return images;
    parseWimXml(xml,images);
    bootIndex=wimBootIndex(head);
    return images;
}

inline const WimImage *winPeImage(const QList<WimImage> &images,quint32 bootIndex)
{
    if (bootIndex)
        for (const auto &image : images)
            if (image.index>0 && quint32(image.index)==bootIndex) return &image;
    for (const auto &image : images)
        if (image.index==2 && image.major) return &image;
    for (const auto &image : images)
        if (image.index>0 && image.major) return &image;
    return images.size()==1 && images.first().index==1?&images.first():nullptr;
}

inline WindowsInfo windowsInfo(const QString &isoPath)
{
    WindowsInfo info;
    quint32 bootIndex=0;
    const auto boot=wimImages(isoPath,"sources/boot.wim",&bootIndex);
    const auto *source=winPeImage(boot,bootIndex);
    if (source && source->major) {
        info.major=source->major; info.minor=source->minor;
        info.build=source->build; info.revision=source->revision;
        if (!source->language.isEmpty()) info.uiLanguage=source->language;
    }
    QList<WimImage> install=wimImages(isoPath,"sources/install.wim");
    if (install.isEmpty()) install=wimImages(isoPath,"sources/install.esd");
    if (install.isEmpty()) install=wimImages(isoPath,"sources/install.swm");
    if ((!source || !source->major) && !install.isEmpty()) {
        if (!install.first().language.isEmpty()) info.uiLanguage=install.first().language;
        info.major=install.first().major; info.minor=install.first().minor;
        info.build=install.first().build; info.revision=install.first().revision;
    }
    if (source && !install.isEmpty() && (source->architecture==0 || source->architecture==9 || source->architecture==12) &&
        std::all_of(install.cbegin(),install.cend(),[source](const WimImage &img) {
            return img.architecture==source->architecture;
        })) info.portableArch=source->architecture==12?"arm64":source->architecture==0?"x86":"amd64";
    for (const auto &img : install) {
        QString name=!img.display.isEmpty()?img.display:img.description;
        if (name.isEmpty()) name=img.name.simplified();
        if (name.isEmpty()) name="Unknown Windows Version";
        info.editions<<QString::number(img.index)+" · "+name;
        info.editionIndexes<<img.index;
    }
    // Windows 10 builds above 20000 report themselves as Windows 11 in Rufus.
    if (info.build>20000) info.major=qMax(info.major,11);
    return info;
}
inline void require(bool ok, QString message) { if (!ok) throw message; }

inline void run(QString program, QStringList args, QByteArray input = {}, QString output = {}, Size limit=0,
    const std::function<void(int)> &progress={})
{
    QProcess p;
    const auto root=qEnvironmentVariable("FUSCUS_APPDIR");
    if (!root.isEmpty()) {
        const auto exe=root+"/tools/"+QFileInfo(program).fileName();
        if (QFileInfo(exe).isExecutable()) program=exe;
    }
    if (!output.isEmpty()) p.setStandardOutputFile(output);
    else if (!progress) p.setStandardOutputFile(QProcess::nullDevice());
    p.start(program,args);
    require(p.waitForStarted(),program + " — " + p.errorString());
    if (!input.isEmpty()) p.write(input);
    p.closeWriteChannel();
    QString progressTail;
    auto readPercent=[&] {
        if (!progress) return;
        progressTail+=QString::fromLatin1(p.readAllStandardOutput());
        static const QRegularExpression indicator(R"((?:^|[\s\x08])(\d{1,3})%)");
        auto matches=indicator.globalMatch(progressTail);
        int end=0;
        while (matches.hasNext()) {
            const auto match=matches.next();
            progress(qBound(0,match.captured(1).toInt(),100));
            end=match.capturedEnd();
        }
        progressTail=progressTail.mid(end).right(16);
    };
    while (p.state()!=QProcess::NotRunning && !p.waitForFinished(250)) {
        readPercent();
        if (limit && QFileInfo(output).size()>limit) {
            p.kill(); p.waitForFinished();
            throw QString("MSG_089");
        }
        if (cancelled) {
            p.kill(); p.waitForFinished();
            throw QString("MSG_211");
        }
    }
    readPercent();
    if (limit) require(QFileInfo(output).size()<=limit,"MSG_089");
    require(!cancelled,"MSG_211");
    require(p.exitStatus()==QProcess::NormalExit && !p.exitCode(),
            program + " — " + QString::fromLocal8Bit(p.readAllStandardError()).right(600));
}

inline void create(const QString &path, Size size)
{
    QFile f(path);
    require(f.open(QIODevice::NewOnly|QIODevice::WriteOnly) && f.resize(size),path+" — "+f.errorString());
}

inline void save(const QString &path, const QByteArray &data)
{
    QFile f(path);
    require(f.open(QIODevice::NewOnly|QIODevice::WriteOnly) && f.write(data)==data.size() && f.flush(),
            "MSG_065");
}

// Keep holes sparse, even for targets much larger than the local free space.
inline void overlay(const QString &image, const QString &part, Size base)
{
    QFile in(part), out(image);
    require(in.open(QIODevice::ReadOnly) && out.open(QIODevice::ReadWrite) &&
            in.size()<=out.size()-base, "MSG_089");
    for (Size pos=0; pos<in.size();) {
        require(!cancelled,"MSG_211");
        Size start=lseek(in.handle(),pos,SEEK_DATA);
        if (start<0 && errno==ENXIO) break;
        Size end=start<0 ? -1 : lseek(in.handle(),start,SEEK_HOLE);
        if (start<0 || end<=start) { start=pos; end=in.size(); }
        require(in.seek(start) && out.seek(base+start),"MSG_064");
        while (start<end) {
            require(!cancelled,"MSG_211");
            Size n=qMin(end-start,4*MiB);
            QByteArray block=in.read(n);
            require(block.size()==n && out.write(block)==n,"MSG_065");
            start+=n;
        }
        pos=end;
    }
    require(out.flush(),out.errorString());
}

inline void boot(const QString &path,Mode mode,bool fat16)
{
    #include "../ms-sys/inc/br_fat32_0x0.h"
    #include "../ms-sys/inc/br_fat32fd_0x52.h"
    #include "../ms-sys/inc/br_fat32fd_0x3f0.h"
    #include "../ms-sys/inc/br_fat32pe_0x52.h"
    #include "../ms-sys/inc/br_fat32pe_0x3f0.h"
    #include "../ms-sys/inc/br_fat32pe_0x1800.h"
    QFile f(path);
    require(f.open(QIODevice::ReadWrite),path);
    for (int base : {0, 6*512}) {
        auto put=[&](int offset, const auto &bytes) {
            require(f.seek(base+offset) && f.write(reinterpret_cast<const char*>(bytes),sizeof bytes)==sizeof bytes,
                    "MSG_076");
        };
        // write_fat_16_*_br and write_fat_32_*_br in src/ms-sys.
        if (fat16) {
            if (mode==ReactOS) {
                #include "../ms-sys/inc/br_fat16ros_0x0.h"
                #include "../ms-sys/inc/br_fat16ros_0x3e.h"
                put(0,br_fat16_0x0); put(0x3e,br_fat16_0x3e);
            } else {
                #include "../ms-sys/inc/br_fat16_0x0.h"
                put(0,br_fat16_0x0);
                if (mode==FreeDos) {
                    #include "../ms-sys/inc/br_fat16fd_0x3e.h"
                    put(0x3e,br_fat16_0x3e);
                } else {
                    #include "../ms-sys/inc/br_fat16_0x3e.h"
                    put(0x3e,br_fat16_0x3e);
                }
            }
            break;
        }
        put(0,br_fat32_0x0);
        if (mode==ReactOS) {
            #include "../ms-sys/inc/br_fat32ros_0x52.h"
            #include "../ms-sys/inc/br_fat32ros_0x3f0.h"
            #include "../ms-sys/inc/br_fat32ros_0x1c00.h"
            put(0x52,br_fat32ros_0x52); put(0x3f0,br_fat32ros_0x3f0);
            put(0x1c00,br_fat32ros_0x1c00);
        } else if (mode==MsDos) {
            #include "../ms-sys/inc/br_fat32_0x52.h"
            #include "../ms-sys/inc/br_fat32_0x3f0.h"
            put(0x52,br_fat32_0x52); put(0x3f0,br_fat32_0x3f0);
        } else if (mode==FreeDos) {
            put(0x52,br_fat32_0x52);
            put(0x3f0,br_fat32_0x3f0);
        } else {
            require(f.seek(base+0x52) && f.write(reinterpret_cast<const char*>(br_fat32pe_0x52),
                512-0x52)==512-0x52,"MSG_076");
            // Preserve the FSInfo next-free hint at 0x3f0 in both copies.
            require(f.seek(base+0x400) && f.write(reinterpret_cast<const char*>(br_fat32pe_0x3f0+16),
                sizeof br_fat32pe_0x3f0-16)==sizeof br_fat32pe_0x3f0-16,"MSG_076");
            put(0x1800,br_fat32pe_0x1800);
        }
    }
    require(f.flush(),f.errorString());
}

inline QString find(const QString &root, const QString &relative)
{
    QString path=root;
    for (const auto &name : relative.split('/')) {
        bool found=false;
        for (const auto &entry : QDir(path).entryList(QDir::AllEntries|QDir::NoDotAndDotDot|QDir::Hidden))
            if (!entry.compare(name,Qt::CaseInsensitive)) {
                path+="/"+entry; found=true; break;
            }
        if (!found) return {};
    }
    return path;
}

inline QString windowsTimeZone(const QByteArray &zone=QTimeZone::systemTimeZoneId())
{
    return QString::fromUtf8(QTimeZone::ianaIdToWindowsId(zone));
}
inline QString systemLocaleName()
{
    QString name=QLocale::system().name().replace('_','-');
    return (name.isEmpty() || name=="C")?QString("en-US"):name;
}
inline QString systemInputLocale()
{
    static const QMap<QString,QString> lcids={
        {"en-US","0409:00000409"},{"en-GB","0809:00000809"},{"ru-RU","0419:00000419"},
        {"uk-UA","0422:00000422"},{"de-DE","0407:00000407"},{"fr-FR","040c:0000040c"},
        {"es-ES","0c0a:0000040a"},{"it-IT","0410:00000410"},{"pl-PL","0415:00000415"},
        {"pt-BR","0416:00000416"},{"pt-PT","0816:00000816"},{"tr-TR","041f:0000041f"},
        {"zh-CN","0804:00000804"},{"ja-JP","0411:00000411"},{"ko-KR","0412:00000412"}};
    QString loc=systemLocaleName();
    if (lcids.contains(loc)) return lcids.value(loc);
    QString lang=loc.section('-',0,0);
    for (auto it=lcids.begin(); it!=lcids.end(); ++it)
        if (it.key().section('-',0,0)==lang) return it.value();
    return "0409:00000409";
}
inline QString sanitizeUsername(QString name)
{
    name=name.trimmed();
    static const QStringList unallowed={
        "Administrator","Järjestelmänvalvoja","Administrateur","Rendszergazda",
        "Administrador","Администратор","Administratör","Guest","DefaultAccount",
        "WDAGUtilityAccount","HelpAssistant","KRBTGT","Local","NONE","SYSTEM"};
    for (const QString &bad : unallowed)
        if (name.compare(bad,Qt::CaseInsensitive)==0) return QString();
    static const QString invalid=QStringLiteral("/\\[]:;|=,+*?<>%@&\"");
    for (QChar &c : name)
        if (c.unicode()<0x20 || invalid.contains(c)) c='_';
    return name;
}

// CreateUnattendXml() from wue.c, including all Windows User Experience options.
inline QByteArray answer(const Plan &p)
{
    QByteArray xml;
    QXmlStreamWriter x(&xml);
    x.setAutoFormatting(true);
    x.writeStartDocument();
    x.writeStartElement("unattend");
    x.writeDefaultNamespace("urn:schemas-microsoft-com:unattend");
    x.writeNamespace("http://schemas.microsoft.com/WMIConfig/2002/State","wcm");
    x.writeNamespace("http://www.w3.org/2001/XMLSchema-instance","xsi");
    auto settings=[&](QString pass) {
        x.writeStartElement("settings");
        x.writeAttribute("pass",pass);
    };
    auto component=[&](QString name) {
        x.writeStartElement("component");
        x.writeAttribute("name","Microsoft-Windows-"+name);
        x.writeAttribute("processorArchitecture",p.arch);
        x.writeAttribute("language","neutral");
        x.writeAttribute("publicKeyToken","31bf3856ad364e35");
        x.writeAttribute("versionScope","nonSxS");
    };
    auto command=[&](const QString &tag,int order,const QString &path) {
        x.writeStartElement(tag);
        x.writeAttribute("wcm:action","add");
        x.writeTextElement("Order",QString::number(order));
        x.writeTextElement(tag=="RunSynchronousCommand"?"Path":"CommandLine",path);
        x.writeEndElement();
    };
    QString username=sanitizeUsername(p.username);
    if (p.winPePass()) {
        settings("windowsPE");
        component("Setup");
        x.writeStartElement("UserData");
        x.writeTextElement("AcceptEula","true");
        x.writeStartElement("ProductKey");
        x.writeEmptyElement("Key");
        x.writeEndElement();
        x.writeEndElement();
        if (p.silent) {
            x.writeStartElement("DiskConfiguration");
            x.writeTextElement("WillShowUI","OnError");
            if (p.noEncryption) x.writeTextElement("DisableEncryptedDiskProvisioning","true");
            // Rufus safety check for the installation medium before wiping disk 0.
            x.writeStartElement("Disk");
            x.writeAttribute("wcm:action","modify");
            x.writeTextElement("DiskID","1");
            x.writeStartElement("ModifyPartitions");
            x.writeStartElement("ModifyPartition");
            x.writeAttribute("wcm:action","modify");
            x.writeTextElement("Order","1");
            x.writeTextElement("PartitionID","2");
            x.writeTextElement("Label","RUFUS_BOOT");
            x.writeEndElement(); x.writeEndElement(); x.writeEndElement();
            x.writeStartElement("Disk");
            x.writeAttribute("wcm:action","add");
            x.writeTextElement("DiskID","0");
            x.writeTextElement("WillWipeDisk","true");
            x.writeStartElement("CreatePartitions");
            auto part=[&](int order,const QString &type,const QString &size,const QString &extend) {
                x.writeStartElement("CreatePartition");
                x.writeAttribute("wcm:action","add");
                x.writeTextElement("Order",QString::number(order));
                x.writeTextElement("Type",type);
                if (!size.isEmpty()) x.writeTextElement("Size",size);
                if (!extend.isEmpty()) x.writeTextElement("Extend",extend);
                x.writeEndElement();
            };
            part(1,"EFI","260","");
            part(2,"MSR","16","");
            part(3,"Primary","","true");
            x.writeEndElement();
            x.writeStartElement("ModifyPartitions");
            auto modpart=[&](int order,int id,const QString &label,const QString &letter,const QString &fmt) {
                x.writeStartElement("ModifyPartition");
                x.writeAttribute("wcm:action","add");
                x.writeTextElement("Order",QString::number(order));
                x.writeTextElement("PartitionID",QString::number(id));
                x.writeTextElement("Label",label);
                if (!letter.isEmpty()) x.writeTextElement("Letter",letter);
                x.writeTextElement("Format",fmt);
                x.writeEndElement();
            };
            modpart(1,1,"EFI","","FAT32");
            modpart(2,3,"Windows","C","NTFS");
            x.writeEndElement(); x.writeEndElement();
            x.writeEndElement();
            x.writeStartElement("ImageInstall");
            x.writeStartElement("OSImage");
            x.writeTextElement("WillShowUI","OnError");
            x.writeStartElement("InstallFrom");
            x.writeStartElement("MetaData");
            x.writeAttribute("wcm:action","add");
            x.writeTextElement("Key","/IMAGE/INDEX");
            x.writeTextElement("Value",QString::number(qMax(1,p.edition)));
            x.writeEndElement(); x.writeEndElement();
            x.writeStartElement("InstallTo");
            x.writeTextElement("DiskID","0");
            x.writeTextElement("PartitionID","3");
            x.writeEndElement(); x.writeEndElement(); x.writeEndElement();
        }
        if (p.requirements) {
            x.writeStartElement("RunSynchronous");
            int i=0;
            for (QString key : {"BypassTPMCheck","BypassSecureBootCheck","BypassRAMCheck"})
                command("RunSynchronousCommand",++i,
                    "reg add HKLM\\SYSTEM\\Setup\\LabConfig /v "+key+" /t REG_DWORD /d 1 /f");
            x.writeEndElement();
        }
        x.writeEndElement(); // Setup
        if (p.silent) {
            component("International-Core-WinPE");
            x.writeTextElement("UILanguage",p.uiLanguage.isEmpty()?QString("en-US"):p.uiLanguage);
            x.writeEndElement();
        }
        x.writeEndElement(); // windowsPE settings
    }
    QStringList specialize;
    if (p.offline)
        specialize<<"reg add \"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\OOBE\" /v BypassNRO /t REG_DWORD /d 1 /f";
    if (p.qol) {
        specialize<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\OneDrive\" /v DisableFileSyncNGSC /t REG_DWORD /d 1 /f";
        specialize<<"PowerShell -NonInteractive -WindowStyle Hidden -Command \"Remove-Item -Path $env:SystemRoot\\System32\\OneDriveSetup.exe -Force -Confirm:$false; Remove-Item -Path $env:SystemRoot\\SysWOW64\\OneDriveSetup.exe -Force -Confirm:$false;\"";
        specialize<<"PowerShell -NonInteractive -WindowStyle Hidden -Command \"Get-AppxProvisionedPackage -Online | Where-Object {$_.PackageName -like '*Outlook*'} | Remove-AppxProvisionedPackage -Online\"";
        specialize<<"PowerShell -NonInteractive -WindowStyle Hidden -Command \"Get-AppxPackage -AllUsers *Outlook* | Remove-AppxPackage -AllUsers\"";
        specialize<<"PowerShell -NonInteractive -WindowStyle Hidden -Command \"Get-AppxProvisionedPackage -Online | Where-Object {$_.PackageName -like '*Teams*'} | Remove-AppxProvisionedPackage -Online\"";
        specialize<<"PowerShell -NonInteractive -WindowStyle Hidden -Command \"Get-AppxPackage -AllUsers *Teams* | Remove-AppxPackage -AllUsers\"";
    }
    if (!specialize.isEmpty()) {
        settings("specialize");
        component("Deployment");
        x.writeStartElement("RunSynchronous");
        for (int i=0;i<specialize.size();i++)
            command("RunSynchronousCommand",i+1,specialize.at(i));
        x.writeEndElement(); x.writeEndElement(); x.writeEndElement();
    }
    QStringList logon;
    bool shellSetup=p.privacy || p.silent || p.regional || !username.isEmpty() ||
        p.qol || p.ms2023 || p.skuSiPolicy;
    if (!username.isEmpty()) {
        logon<<QString("net user \"%1\" /logonpasswordchg:yes").arg(username);
        logon<<"net accounts /maxpwage:unlimited";
    }
    if (p.skuSiPolicy)
        logon<<"cmd /c mountvol S: /S && copy %WINDIR%\\system32\\SecureBootUpdates\\SkuSiPolicy.p7b S:\\EFI\\Microsoft\\Boot && mountvol S: /D";
    if (p.qol) {
        logon<<"reg add \"HKLM\\System\\CurrentControlSet\\Control\\Session Manager\\Power\" /v HiberbootEnabled /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\" /v ShowCopilotButton /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\WindowsCopilot\" /v TurnOffWindowsCopilot /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search\" /v SearchboxTaskbarMode /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Search\" /v SearchboxTaskbarModeCache /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\CloudContent\" /v DisableWindowsConsumerFeatures /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager\" /v SystemPaneSuggestionsEnabled /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Search\" /v BingSearchEnabled /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\Device Metadata\" /v PreventDeviceMetadataFromNetwork /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Dsh\" /v AllowNewsAndInterests /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\Windows Feeds\" /v EnableFeeds /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Communications\" /v ConfigureChatAutoInstall /t REG_DWORD /d 0 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Windows\\CloudContent\" /v DisableCloudOptimizedContent /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKLM\\Software\\Policies\\Microsoft\\Edge\" /v HideFirstRunExperience /t REG_DWORD /d 1 /f";
        logon<<"reg add \"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\" /v Start_Layout /t REG_DWORD /d 1 /f";
        logon<<"PowerShell -NonInteractive -WindowStyle Hidden -Command \"Set-ItemProperty -Path 'Registry::HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Start' -Name 'VisiblePlaces' -Value $([convert]::FromBase64String('ztU0LVr6Q0WC8iLm6vd3PC+zZ+PeiVVDv85h83sYqTe8JIoUDNaJQqCAbtm7okiCRIF1/g0IrkKL2jTtl7ZjlEqwvXRK+WhPi9ZDmAcdqLyGCHNSqlFDQp97J3ZYRlnU')) -Type 'Binary'\"";
        logon<<"reg add \"HKCU\\Software\\Classes\\CLSID\\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\\InprocServer32\" /ve /t REG_SZ /d \"\" /f";
    }
    bool oobe=shellSetup || p.noEncryption;
    if (oobe) {
        settings("oobeSystem");
        if (shellSetup) {
            component("Shell-Setup");
            if (p.privacy || p.silent) {
                x.writeStartElement("OOBE");
                x.writeTextElement("HideEULAPage","true");
                x.writeTextElement("ProtectYourPC","3");
                if (p.silent) {
                    x.writeTextElement("HideOnlineAccountScreens","true");
                    x.writeTextElement("HideWirelessSetupInOOBE","true");
                }
                x.writeEndElement();
            }
            if (p.regional) {
                QString zone=windowsTimeZone();
                if (!zone.isEmpty()) x.writeTextElement("TimeZone",zone);
            }
            if (!username.isEmpty()) {
                x.writeStartElement("UserAccounts");
                x.writeStartElement("LocalAccounts");
                x.writeStartElement("LocalAccount");
                x.writeAttribute("wcm:action","add");
                x.writeTextElement("Name",username);
                x.writeTextElement("DisplayName",username);
                x.writeTextElement("Group","Administrators;Power Users");
                x.writeStartElement("Password");
                x.writeTextElement("Value","UABhAHMAcwB3AG8AcgBkAA==");
                x.writeTextElement("PlainText","false");
                x.writeEndElement();
                x.writeEndElement(); x.writeEndElement(); x.writeEndElement();
            }
            if (!logon.isEmpty()) {
                x.writeStartElement("FirstLogonCommands");
                for (int i=0;i<logon.size();i++)
                    command("SynchronousCommand",i+1,logon.at(i));
                x.writeEndElement();
            }
            x.writeEndElement(); // Shell-Setup
        }
        if (p.regional) {
            component("International-Core");
            QString locale=systemLocaleName();
            x.writeTextElement("InputLocale",systemInputLocale());
            x.writeTextElement("SystemLocale",locale);
            x.writeTextElement("UserLocale",locale);
            x.writeTextElement("UILanguage",locale);
            x.writeTextElement("UILanguageFallback","en-US");
            x.writeEndElement();
        }
        if (p.noEncryption) {
            component("SecureStartup-FilterDriver");
            x.writeTextElement("PreventDeviceEncryption","true");
            x.writeEndElement();
            component("EnhancedStorage-Adm");
            x.writeTextElement("TCGSecurityActivationDisabled","1");
            x.writeEndElement();
        }
        x.writeEndElement(); // oobeSystem
    }
    if (p.offlineDrives || p.sMode) {
        settings("offlineServicing");
        if (p.offlineDrives) {
            component("PartitionManager");
            x.writeTextElement("SanPolicy","4");
            x.writeEndElement();
        }
        if (p.sMode) {
            component("CodeIntegrity");
            x.writeTextElement("SkuPolicyRequired","1");
            x.writeEndElement();
        }
        x.writeEndElement();
    }
    x.writeEndDocument();
    return xml;
}

#include "iso-config.h"
#include "iso-stream.h"

inline void extract(const Plan &p, const QString &root,bool keepBootFiles=false,
    const std::function<void(int)> &progress={},const QStringList &exclude={})
{
    QStringList args={"x",keepBootFiles?"-aos":"-y","-o"+root};
    if (progress) args<<"-bso0"<<"-bsp1";
    if (!exclude.isEmpty()) args<<"-ssc-";
    for (const auto &path : exclude) args<<"-x!"+path;
    run("7z",args<< "--" << p.input,{},{},0,progress);
    normalizeIsoTree(root);
}

inline QString installationImage(const QString &root)
{
    for (QString name : {"install.wim","install.esd","install.swm"}) {
        auto path=find(root,"sources/"+name);
        if (!path.isEmpty()) return path;
    }
    return {};
}

// DISM accepts a wildcard. Check the actual split set before diskpart
// cleans the target, including part order and the shared WIM GUID.
inline void checkInstallSet(const QString &iso)
{
    QByteArray first;
    int total=1;
    for (int part=1;part<=total;++part) {
        require(!cancelled,"MSG_211");
        QList<QPair<qint64,qint64>> spans;
        qint64 bytes=0;
        if (part==1 && (isoExtents(iso,"sources/install.wim",spans,&bytes) ||
                        isoExtents(iso,"sources/install.esd",spans,&bytes))) return;
        const QString path=part==1?QStringLiteral("sources/install.swm"):
            QStringLiteral("sources/install%1.swm").arg(part);
        QByteArray header;
        require(isoExtents(iso,path,spans,&bytes) && bytes>=208 &&
            isoRead(iso,spans,0,208,header) && header.startsWith(QByteArray("MSWIM\0\0\0",8)) &&
            le16(header,40)==part,path);
        if (part==1) {
            first=header;
            total=le16(header,42);
            require(total>0 && total<=1024,path);
        }
        require(le16(header,42)==total && header.mid(24,16)==first.mid(24,16),path);
    }
}

inline QStringList applyWindowsImage(const QString &file,int index,const QString &target)
{
    QStringList args={"apply",file,QString::number(index),target};
    if (file.endsWith(".swm",Qt::CaseInsensitive)) {
        QDir dir=QFileInfo(file).absoluteDir();
        const QRegularExpression part("^install[0-9]+[.]swm$",QRegularExpression::CaseInsensitiveOption);
        for (const auto &name : dir.entryList(QDir::Files))
            if (part.match(name).hasMatch()) args<<"--ref="+dir.filePath(name);
    }
    return args;
}

inline QString editions(const Plan &p,const QString &dir)
{
    try {
        const auto info=windowsInfo(p.input);
        if (!info.editions.isEmpty()) return info.editions.join('\n');
        // Let wimlib read layouts whose XML resource our ISO reader cannot locate.
        const QString root=dir+"/editions";
        run("7z",{"x","-y","-ssc-","-o"+root,"-i!sources/install.wim",
            "-i!sources/install.esd","-i!sources/install.swm","--",p.input});
        const auto file=installationImage(root);
        require(!file.isEmpty(),"MSG_081");
        run("wimlib-imagex",{"info",file,"--xml"},{},dir+"/editions.xml");
        QFile xml(dir+"/editions.xml");
        require(xml.open(QIODevice::ReadOnly),"MSG_064");
        QList<WimImage> images;
        parseWimXml(xml.readAll(),images);
        QStringList names;
        for (const auto &image : images)
            if (image.index>0) names<<QString::number(image.index)+" · "+image.name.simplified();
        require(!names.isEmpty(),"MSG_073");
        QDir(root).removeRecursively();
        QFile::remove(xml.fileName());
        return names.join("\n");
    } catch (const QString &error) { return "!"+error; }
}

inline QString md5File(const QString &path)
{
    QFile f(path);
    require(f.open(QIODevice::ReadOnly),"MSG_064");
    QCryptographicHash hash(QCryptographicHash::Md5);
    while (!f.atEnd()) {
        require(!cancelled,"MSG_211");
        auto block=f.read(4*MiB);
        require(!block.isEmpty() || f.atEnd(),"MSG_064");
        hash.addData(block);
    }
    return QString::fromLatin1(hash.result().toHex());
}

// UpdateMD5Sum() from hash.c: install the uefi-md5sum bootloaders and update md5sum.txt.
inline void validateMedia(const Plan &p, const QString &root)
{
    if (p.mode!=Windows && p.mode!=Uefi) return;
    QString efi=find(root,"efi");
    QString boot=efi.isEmpty()?QString():find(efi,"boot");
    QSet<QString> added;
    auto relative=[&](const QString &path) {
        return QDir(root).relativeFilePath(path).replace('\\','/');
    };
    if (!boot.isEmpty()) {
        const auto entries=QDir(boot).entryInfoList(QDir::Files|QDir::Hidden);
        for (const QFileInfo &info : entries) {
            QString name=info.fileName();
            if (!name.startsWith("boot",Qt::CaseInsensitive) || !name.endsWith(".efi",Qt::CaseInsensitive))
                continue;
            QString asset=p.assets+"/md5/"+name.toLower();
            if (!QFileInfo::exists(asset)) continue;
            QString original=boot+"/"+name.left(name.size()-4)+"_original.efi";
            if (QFileInfo::exists(original)) continue;
            QString oldRel=relative(info.absoluteFilePath()).toLower();
            require(QFile::rename(info.absoluteFilePath(),original),"MSG_065");
            require(QFile::copy(asset,info.absoluteFilePath()),"MSG_065");
            added.insert(oldRel);
        }
    }
    require(!added.isEmpty(),"MSG_091");
    // Build the validator's list from the final tree. ISO checksums may refer
    // to replaced loaders or to an install.wim that was split for FAT32.
    QString md5Path=find(root,"md5sum.txt");
    if (md5Path.isEmpty()) md5Path=root+"/md5sum.txt";
    QStringList lines;
    quint64 total=0;
    QDirIterator it(root,QDir::Files|QDir::Hidden|QDir::System,QDirIterator::Subdirectories);
    while (it.hasNext()) {
        it.next();
        if (it.fileInfo().isSymLink()) continue;
        QString rel=relative(it.filePath());
        QString key=rel.toLower();
        if (key=="md5sum.txt" || added.contains(key)) continue;
        lines<<md5File(it.filePath())+"  ./"+rel;
        total+=quint64(it.fileInfo().size());
    }
    std::sort(lines.begin(),lines.end(),[](const QString &a,const QString &b) {
        return a.mid(36).compare(b.mid(36),Qt::CaseInsensitive)<0;
    });
    QString out;
    if (total) out+="# md5sum_totalbytes = 0x"+QString::number(total,16)+"\n";
    for (const QString &line : lines) out+=line+"\n";
    QFile f(md5Path);
    const auto bytes=out.toUtf8();
    require(f.open(QIODevice::WriteOnly|QIODevice::Truncate) && f.write(bytes)==bytes.size() && f.flush(),"MSG_065");
}

inline const QString diskcopyHash="95fc0786f5bc0a6db5c0604b31ac18fbed0502a2c6858e5fb02a647983ae03c7";
inline const QString grldrHash="19ba57329be745ceae46354c5d411b7d8efec6802cfd7f6fee986df4b763f6fe";

// GetPeArch / MachineToArch and efi_archname in parser.c, rufus.c and iso.c.
inline QString efiArchitecture(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return {};
    const auto dos=file.read(64);
    if (dos.size()!=64 || !dos.startsWith("MZ") || !file.seek(le32(dos,60))) return {};
    const auto pe=file.read(96);
    if (pe.size()!=96 || le32(pe,0)!=0x4550 || le16(pe,20)<70 ||
        (le16(pe,24)!=0x10b && le16(pe,24)!=0x20b) || le16(pe,92)!=10) return {};
    switch (le16(pe,4)) {
    case 0x14c: return "ia32";
    case 0x8664: return "x64";
    case 0x1c0: case 0x1c2: case 0x1c4: return "arm";
    case 0xaa64: return "aa64";
    case 0x5064: return "riscv64";
    case 0x6264: return "loongarch64";
    default: return {};
    }
}

#include "iso-efi.h"

inline int isolinuxVersion(const QString &iso,QString &config,const QByteArray &listing={})
{
    QStringList candidates={"isolinux/isolinux.bin","boot/isolinux/isolinux.bin","isolinux.bin"};
    static const QRegularExpression loader(R"(^(?:[a-z0-9_+.-]+/){0,12}(?:isolinux|boot)\.bin$)");
    for (const auto &line : listing.split('\n')) {
        const auto path=QString::fromLatin1(line.simplified().split(' ').value(5));
        if (loader.match(path).hasMatch() && !path.contains("../") && !candidates.contains(path))
            candidates<<path;
        if (candidates.size()>=32) break;
    }
    for (const auto &path : candidates) {
        QList<QPair<qint64,qint64>> spans;
        qint64 size=0;
        QByteArray code;
        if (!isoExtents(iso,path,spans,&size) || size<256 || size>MiB ||
            !isoRead(iso,spans,0,size,code)) continue;
        if (!code.contains("ISOLINUX ")) continue;
        QString cfg;
        for (const auto &name : {"isolinux.cfg","syslinux.cfg","extlinux.conf"}) {
            const auto menu=QDir::cleanPath(QFileInfo(path).path()+"/"+name);
            if (isoExtents(iso,menu,spans,&size) && size>0) { cfg=menu; break; }
        }
        if (cfg.isEmpty()) continue;
        if (config.isEmpty()) config=cfg;
        if (code.indexOf("ISOLINUX 4.07 ",64)>=0) {
            config=cfg;
            return 4;
        }
        const auto module=QDir::cleanPath(QFileInfo(path).path()+"/ldlinux.c32");
        if (code.indexOf("ISOLINUX 6.04 6.04-pre1",64)>=0 &&
            ((isoExtents(iso,module,spans,&size) && size>0) ||
             (module!="ldlinux.c32" && isoExtents(iso,"ldlinux.c32",spans,&size) && size>0))) {
            config=cfg;
            return 6;
        }
        if (!QFileInfo("/usr/bin/syslinux").isExecutable()) continue;
        const auto banner=QRegularExpression(R"(ISOLINUX ([0-9]+[.][0-9]+) ([^\x00\r\n]{1,96}))")
            .match(QString::fromLatin1(code.mid(64)));
        if (!banner.hasMatch()) continue;
        QProcess installed;
        installed.start("/usr/bin/syslinux",{"--version"});
        if (!installed.waitForFinished(2500) || installed.exitCode()!=0) continue;
        const auto release=QRegularExpression(R"(\bsyslinux ([0-9]+[.][0-9]+) ([^\r\n]{1,96}))",
            QRegularExpression::CaseInsensitiveOption).match(QString::fromLatin1(
                installed.readAllStandardOutput()+installed.readAllStandardError()));
        if (!release.hasMatch() || banner.captured(1)!=release.captured(1) ||
            banner.captured(2).trimmed()!=release.captured(2).trimmed()) continue;
        // A negative major version selects the system installer and records
        // whether the runtime also needs an ldlinux.c32 module.
        const int major=banner.captured(1).section('.',0,0).toInt();
        if (major>=5 && !(isoExtents(iso,module,spans,&size) && size>0) &&
            !(isoExtents(iso,"ldlinux.c32",spans,&size) && size>0)) continue;
        if (major>0) {
            config=cfg;
            return -major;
        }
    }
    return 0;
}

inline QString isoGrubPrefix(const QString &root);

inline void populate(const Plan &p, const QString &root,const QString &volume,bool installedSyslinux=false,
    const std::function<void(int)> &progress={},const QString &scratch={})
{
    if (p.mode==Syslinux4 || p.mode==Syslinux6 || p.mode==Isolinux) {
        const bool v6=p.mode==Syslinux6 || (p.mode==Isolinux && p.isoSyslinux==6);
        if (p.mode==Isolinux) {
            if (progress && p.iso9660 && !installedSyslinux) streamArchive(p,root,progress);
            else extract(p,root,installedSyslinux,progress);
            require(installedSyslinux || find(root,"ldlinux.sys").isEmpty(),"MSG_074");
            auto cfg=p.isolinuxConfig.isEmpty()?QString():find(root,p.isolinuxConfig);
            if (p.isolinuxConfig.isEmpty()) {
                cfg=find(root,"isolinux/isolinux.cfg");
                if (cfg.isEmpty()) cfg=find(root,"boot/isolinux/isolinux.cfg");
                if (cfg.isEmpty()) cfg=find(root,"isolinux.cfg");
            }
            require(!cfg.isEmpty(),"MSG_076");
            if ((v6 || (installedSyslinux && p.isoSyslinux<=-5)) && find(root,"ldlinux.c32").isEmpty()) {
                const auto relative=QDir(root).relativeFilePath(QFileInfo(cfg).dir().filePath("ldlinux.c32"));
                const auto module=find(root,relative);
                require(!module.isEmpty() && QFile::copy(module,root+"/ldlinux.c32"),"ldlinux.c32");
            }
            // src/iso.c gives the architecture-specific openSUSE menu
            // precedence over the root ISO-only menu. Keep the latter.
            const auto original=find(root,"syslinux.cfg");
            const auto relativeMenu=QDir(root).relativeFilePath(cfg).toLower();
            if (!original.isEmpty() && (relativeMenu=="boot/i386/loader/isolinux.cfg" ||
                relativeMenu=="boot/x86_64/loader/isolinux.cfg")) {
                require(find(root,"syslinux.org").isEmpty() && QFile::rename(original,root+"/syslinux.org"),"MSG_065");
            }
            if (find(root,"syslinux.cfg").isEmpty()) {
                // src/iso.c: load the original menu with its own working directory.
                auto path="/"+QDir(root).relativeFilePath(cfg).toUtf8();
                save(root+"/syslinux.cfg","DEFAULT loadconfig\n\nLABEL loadconfig\n  CONFIG "+
                     path+"\n  APPEND "+path.left(path.lastIndexOf('/')+1)+"\n");
            }
        }
        if (!installedSyslinux) {
            QString sys=p.assets+(v6?"/syslinux/ldlinux_v6.sys":"/syslinux/ldlinux_v4.sys");
            QFile loader(sys);
            require(loader.open(QIODevice::ReadOnly),"ldlinux.sys");
            const auto code=loader.readAll();
            save(root+"/ldlinux.sys",code+QByteArray(2*p.sector+(p.sector-code.size()%p.sector)%p.sector,0));
            if (p.mode==Syslinux6)
                require(QFileInfo(p.input).size()>0 && QFile::copy(p.input,root+"/ldlinux.c32"),"ldlinux.c32");
        }
    } else if (p.mode==Grub4Dos) {
        QFile loader(p.input);
        require(loader.open(QIODevice::ReadOnly) && loader.size()==322965,"MSG_076");
        auto bytes=loader.readAll();
        require(QCryptographicHash::hash(bytes,QCryptographicHash::Sha256).toHex()==grldrHash,"MSG_172");
        save(root+"/grldr",bytes);
    } else if (p.mode==MsDos) {
        // ExtractMSDOS and Patch_* from src/dos.c, using the original diskcopy.dll hash.
        QFile dll(p.input);
        require(dll.open(QIODevice::ReadOnly) && dll.size()==0x16ee00,"MSG_076");
        auto data=dll.readAll();
        require(QCryptographicHash::hash(data,QCryptographicHash::Sha256).toHex()==diskcopyHash,"MSG_076");
        QString floppy=QFileInfo(root).absolutePath()+"/dos.img";
        save(floppy,data.mid(0x66d8,1440*1024));
        for (QString name : {"IO.SYS","MSDOS.SYS","COMMAND.COM","MODE.COM","KEYB.COM","KEYBOARD.SYS",
                "KEYBRD2.SYS","KEYBRD3.SYS","KEYBRD4.SYS","DISPLAY.SYS","EGA.CPI","EGA2.CPI","EGA3.CPI"})
            run("mcopy",{"-i",floppy,"::/"+name,root+"/"+name});
        auto patch=[&](QString name,int size,int pos,QByteArray expected,int delta) {
            QFile f(root+"/"+name);
            require(f.open(QIODevice::ReadWrite) && f.size()==size && f.seek(pos) &&
                f.read(8)==QByteArray::fromHex(expected) && f.seek(pos+delta) && f.putChar(char(0xeb)),"MSG_076");
        };
        patch("COMMAND.COM",93040,0x650c,"1580fa037510b80e",4);
        patch("IO.SYS",116736,0x3a8,"fa8075098db69900",2);
    } else if (p.mode==FreeDos) {
        QDir dir(p.assets+"/freedos");
        for (const auto &file : dir.entryList(QDir::Files))
            require(QFile::copy(dir.filePath(file),root+"/"+file),file);
        require(!find(root,"kernel.sys").isEmpty() && !find(root,"command.com").isEmpty(),"MSG_076");
    } else if (p.mode==Shell) {
        auto name=efiArchitecture(p.input).toUpper();
        require(!name.isEmpty() && QDir().mkpath(root+"/EFI/BOOT") &&
                QFile::copy(p.input,root+"/EFI/BOOT/BOOT"+name+".EFI"),"MSG_081");
    } else if (p.mode==Windows || p.mode==Uefi) {
        QStringList oversized;
        if (p.mode==Windows && p.fs=="FAT32" && !scratch.isEmpty()) {
            for (const QString &path : {"sources/install.wim","sources/install.esd"}) {
                QList<QPair<qint64,qint64>> spans;
                qint64 size=0;
                if (isoExtents(p.input,path,spans,&size) && size>=4294967296LL)
                    oversized<<path;
            }
        }
        if (p.mode==Uefi && progress && p.iso9660) streamArchive(p,root,progress);
        else extract(p,root,false,progress,oversized);
        if (progress) progress(-1);
        if (p.gpt || p.mode==Uefi || p.dualWindows) {
            mergeEfiFat(root,p.efiFiles);
            bool found=false;
            for (QString arch : {"x64","ia32","arm","aa64","riscv64","loongarch64"})
                if (!find(root,"efi/boot/boot"+arch+".efi").isEmpty()) { found=true; break; }
            require(found || (p.mode==Uefi && !p.gpt && (p.sector==512 || p.requireGrub) && !isoGrubPrefix(root).isEmpty()),"MSG_091");
        }
        if (p.mode==Windows) {
            require((p.winPe || !find(root,"sources/boot.wim").isEmpty()) && (p.gpt || !find(root,"bootmgr").isEmpty()),
                    "MSG_076");
            QString wim=find(root,"sources/install.wim");
            QString esd=find(root,"sources/install.esd");
            if (!oversized.isEmpty()) {
                require(oversized.size()==1 && wim.isEmpty() && esd.isEmpty(),"MSG_081");
                const auto path=oversized.first();
                const auto source=scratch+"/"+QFileInfo(path).fileName();
                const auto sources=find(root,"sources");
                require(!sources.isEmpty() && find(root,"sources/install.swm").isEmpty(),"MSG_081");
                run("7z",{"x","-so","-ssc-","--",p.input,path},{},source);
                wim=source;
                if (path.endsWith(".esd")) {
                    wim=scratch+"/install.wim";
                    run("wimlib-imagex",{"export",source,"all",wim,"--compress=LZX"});
                }
                run("wimlib-imagex",{"split",wim,sources+"/install.swm","3800"});
                QFile::remove(wim);
                QFile::remove(source);
                wim.clear();
            }
            if (p.fs=="FAT32" && QFileInfo(esd).size()>=4294967296LL) {
                require(wim.isEmpty(),"MSG_081");
                wim=QFileInfo(esd).absolutePath()+"/install.wim";
                run("wimlib-imagex",{"export",esd,"all",wim,"--compress=LZX"});
                require(QFile::remove(esd),"MSG_074");
            }
            if (p.fs=="FAT32" && QFileInfo(wim).size()>=4294967296LL) {
                run("wimlib-imagex",{"split",wim,QFileInfo(wim).absolutePath()+"/install.swm","3800"});
                require(QFile::remove(wim),"MSG_074");
            }
            if (p.customize()) {
                Plan settings=p;
                if (find(root,"efi/boot/bootx64.efi").isEmpty())
                    settings.arch=find(root,"efi/boot/bootaa64.efi").isEmpty()?"x86":"arm64";
                // ApplyWindowsCustomization(): appraiserres.dll workaround for Win11 setup.
                if (p.winPePass()) {
                    QString appraiser=find(root,"sources/appraiserres.dll");
                    if (!appraiser.isEmpty()) {
                        QString backup=QFileInfo(appraiser).absolutePath()+"/appraiserres.bak";
                        QFile::remove(backup);
                        require(QFile::rename(appraiser,backup),"MSG_065");
                        QFile placeholder(appraiser);
                        require(placeholder.open(QIODevice::WriteOnly|QIODevice::Truncate),"MSG_065");
                    }
                }
                // Windows setup honours Autounattend.xml from the root, while options
                // without a windowsPE pass go to sources\$OEM$\$$\Panther\unattend.xml.
                QString targetPath;
                if (p.winPePass() || p.windowsToGo)
                    targetPath=root+"/autounattend.xml";
                else {
                    QString dir=find(root,"sources");
                    require(!dir.isEmpty(),"MSG_074");
                    for (QString part : {"$OEM$","$$","Panther"}) {
                        QString child=find(dir,part);
                        if (child.isEmpty()) {
                            require(QDir(dir).mkdir(part),"MSG_074");
                            child=dir+"/"+part;
                        }
                        dir=child;
                    }
                    targetPath=dir+"/unattend.xml";
                }
                require(find(root,QDir(root).relativeFilePath(targetPath)).isEmpty(),"MSG_074");
                save(targetPath,answer(settings));
                // Windows CA 2023 signed bootloaders live inside boot.wim's EFI_EX/Fonts_EX.
                if (p.ms2023) {
                    QString bootWim=find(root,"sources/boot.wim");
                    QTemporaryDir tmp((scratch.isEmpty()?QFileInfo(root).absolutePath():scratch)+"/efi-ex-XXXXXX");
                    require(!bootWim.isEmpty() && tmp.isValid(),"MSG_074");
                    quint32 index=0;
                    const auto images=wimImagesFile(bootWim,index);
                    const auto *pe=winPeImage(images,index);
                    require(pe && pe->index>0,"MSG_091");
                    run("wimlib-imagex",{"extract",bootWim,QString::number(pe->index),"Windows/Boot/EFI_EX",
                        "Windows/Boot/Fonts_EX","--dest-dir="+tmp.path()});
                    auto replace=[&](const QString &source,const QString &relative) {
                        QString dst=find(root,relative);
                        if (dst.isEmpty()) {
                            auto parent=find(root,relative.section('/',0,-2));
                            require(!parent.isEmpty(),"MSG_074");
                            dst=parent+"/"+relative.section('/',-1);
                        }
                        require(QFileInfo(source).size()>0 &&
                            (!QFileInfo::exists(dst) || QFile::remove(dst)) &&
                            QFile::copy(source,dst),"MSG_074");
                    };
                    QDir fonts(tmp.filePath("Fonts_EX"));
                    const auto names=fonts.entryList(QDir::Files);
                    QString folder=find(root,"efi/microsoft/boot/fonts");
                    require(!names.isEmpty() && !folder.isEmpty(),"MSG_074");
                    for (const QString &name : names)
                        replace(fonts.filePath(name),"efi/microsoft/boot/fonts/"+name.toLower().remove("_ex"));
                    QString loader=settings.arch=="amd64"?"bootx64.efi":
                        settings.arch=="arm64"?"bootaa64.efi":"bootia32.efi";
                    replace(tmp.filePath("EFI_EX/bootmgfw_EX.efi"),"efi/boot/"+loader);
                    QString mgr=tmp.filePath("EFI_EX/bootmgr_EX.efi");
                    if (QFileInfo::exists(mgr)) replace(mgr,"bootmgr.efi");
                }
            }
        }
    }
    if (p.mode==Uefi || p.mode==Isolinux) {
        patchBootLabels(p,root,volume);
        // EFI Syslinux looks for syslinux.cfg even on media with only
        // isolinux.cfg (Tails). Duplicate the already patched version.
        const auto menu=find(root,"efi/boot/isolinux.cfg");
        if (!menu.isEmpty() && find(root,"efi/boot/syslinux.cfg").isEmpty())
            require(QFile::copy(menu,QFileInfo(menu).dir().filePath("syslinux.cfg")),"MSG_065");
    }
    if (p.autorun && find(root,"autorun.inf").isEmpty() && find(root,"autorun.ico").isEmpty() &&
        find(root,"rufus.ico").isEmpty()) {
        QString text=QStringLiteral("\uFEFF; Created by Fuscus %1\r\n; https://b1ack.net\r\n[autorun]\r\nicon=rufus.ico\r\nlabel=").arg(version)+p.label+"\r\n";
        save(root+"/autorun.inf",QByteArray(reinterpret_cast<const char*>(text.utf16()),text.size()*2));
        require(QFile::copy(p.assets+"/icons/rufus.ico",root+"/rufus.ico"),"MSG_069");
    }
    if (!p.extraZip.isEmpty()) streamArchive(p,root,{},true);
    if (p.uefiValidation) validateMedia(p,root);
}

#include "portable.h"
#include "images.h"
#include "casper.h"

// src/iso.c, Debian Live branch. A hybrid image keeps its original extents.
inline QByteArray persistenceConfig(const QByteArray &cfg,bool casper=false,bool inPlace=true)
{
    auto lines=cfg.split('\n');
    bool changed=false, eligible=false;
    for (auto &line : lines) {
        auto tokens=line.split('#').first().simplified().split(' ');
        const auto cmd=tokens.value(0).toLower();
        const bool grub=cmd=="linux" || cmd=="linuxefi" || cmd=="linux16" || cmd=="$linux" || cmd=="${linux}";
        if (!grub && cmd!="append" && !(casper && cmd=="kernel")) continue;
        if (casper) {
            // src/iso.c: preseed, Mint boot=casper, then Ubuntu's kernel path.
            if (tokens.contains("nopersistent") || std::any_of(tokens.cbegin(),tokens.cend(),
                [](const QByteArray &t) { return t.startsWith("persistent-"); })) continue;
            if (!inPlace) {
                if (!grub || !tokens.value(1).startsWith("/casper/vmlinuz") ||
                    std::any_of(tokens.cbegin(),tokens.cend(),[](const QByteArray &t) {
                        return t.startsWith("iso-scan/") || t.startsWith("findiso=") ||
                            t.startsWith("persistent-") || t.startsWith("live-media=") ||
                            (t.startsWith("boot=") && t!="boot=casper");
                    })) continue;
                eligible=true;
            }
            if (tokens.contains("persistent")) {
                if (grub && tokens.contains("maybe-ubiquity")) {
                    line.replace("maybe-ubiquity","");
                    changed=true;
                }
                continue;
            }
            auto preseed=std::find_if(tokens.cbegin(),tokens.cend(),[](const QByteArray &t) {
                return t.startsWith("file=/cdrom/preseed");
            });
            if (preseed!=tokens.cend()) {
                line.insert(line.indexOf(*preseed),"persistent ");
            } else if (tokens.contains("boot=casper")) {
                line.insert(line.indexOf("boot=casper")+11," persistent");
            } else if (cmd!="append" && tokens.value(1).startsWith("/casper/vmlinuz")) {
                line.insert(line.indexOf(tokens.at(1))+tokens.at(1).size()," persistent");
            } else continue;
            if (grub && tokens.contains("maybe-ubiquity")) line.replace("maybe-ubiquity","");
            changed=true;
            continue;
        }
        if (!tokens.contains("boot=live") || tokens.contains("nopersistence")) continue;
        if (!inPlace) {
            // The extracted files live directly on the data partition.
            if (!grub || tokens.contains("persistence-read-only") ||
                std::any_of(tokens.cbegin(),tokens.cend(),[](const QByteArray &token) {
                    return token.startsWith("fromiso=") ||
                        (token.startsWith("findiso=") && token!="findiso=${iso_path}") ||
                        (token.startsWith("live-media-offset=") && token!="live-media-offset=0") ||
                        (token.startsWith("persistence-label=") && token!="persistence-label=persistence");
                })) continue;
            eligible=true;
            line.replace(" findiso=${iso_path}","");
            line.replace("\tfindiso=${iso_path}","");
        }
        // live-boot excludes the entire device hosting /run/live/medium.
        // A zero-offset loop keeps sibling partitions eligible for persistence.
        QByteArray extra;
        if (!tokens.contains("persistence")) extra+=" persistence";
        if (inPlace && std::none_of(tokens.cbegin(),tokens.cend(),[](const QByteArray &t) {
                return t.startsWith("live-media-offset=");
            })) extra+=" live-media-offset=0";
        if (extra.isEmpty()) continue;
        for (int pos=0;(pos=line.indexOf("boot=live",pos))>=0;++pos) {
            int end=pos+9;
            if (pos && QByteArray(" \t").contains(line[pos-1]) &&
                (end==line.size() || QByteArray(" \t\r").contains(line[end]))) {
                // This copy boots directly from the device, not a nested ISO.
                const QByteArray nested=" findiso=${iso_path}";
                if (line.endsWith(nested)) line.chop(nested.size());
                line.insert(end,extra);
                changed=true;
                break;
            }
        }
    }
    if (!inPlace) return eligible?lines.join('\n'):QByteArray();
    if (!changed) return {};
    auto result=lines.join('\n');
    if (result.size()>cfg.size()) {
        lines.removeIf([](const QByteArray &line) { return line.trimmed().startsWith('#'); });
        result=lines.join('\n');
    }
    if (result.size()>cfg.size()) {
        // Recover indentation and blank lines without changing quoted arguments.
        for (auto &line : lines) {
            qsizetype n=0;
            while (n<line.size() && (line.at(n)==' ' || line.at(n)=='\t')) ++n;
            line.remove(0,n);
        }
        lines.removeIf([](const QByteArray &line) { return line.trimmed().isEmpty(); });
        result=lines.join('\n');
    }
    if (result.size()>cfg.size()) return {};
    return result.leftJustified(cfg.size(),' ');
}

inline void configureExtractedPersistence(const QString &root,bool casper=false)
{
    bool configured=false;
    for (const QString &relative : {"","boot/grub","boot/grub2","grub","efi"}) {
        const bool top=relative.isEmpty();
        const auto path=top?root:find(root,relative);
        if (path.isEmpty() || !QFileInfo(path).isDir()) continue;
        QDirIterator it(path,top?QStringList{"grub.cfg"}:QStringList{"*.cfg"},
            QDir::Files|QDir::Hidden|QDir::NoSymLinks,
            top?QDirIterator::NoIteratorFlags:QDirIterator::Subdirectories);
        while (it.hasNext()) {
            require(!cancelled,"MSG_211");
            QFile file(it.next());
            if (it.fileInfo().fileName().compare("loopback.cfg",Qt::CaseInsensitive)==0 ||
                file.size()>MiB) continue;
            require(file.open(QIODevice::ReadOnly),"MSG_064");
            const auto cfg=file.readAll();
            require(file.error()==QFileDevice::NoError,"MSG_064");
            if (cfg.contains('\0')) continue;
            const auto patched=persistenceConfig(cfg,casper,false);
            if (patched.isEmpty()) continue;
            configured=true;
            if (patched==cfg) continue;
            file.close();
            QSaveFile output(file.fileName());
            require(output.open(QIODevice::WriteOnly) && output.write(patched)==patched.size() &&
                output.commit(),"MSG_065");
        }
    }
    require(configured,QStringLiteral("No compatible Live GRUB entry for extracted persistence"));
}

inline QString isoGrubPrefix(const QString &root)
{
    for (const QString &folder : {QStringLiteral("boot/grub"),QStringLiteral("boot/grub2")})
        if (!find(root,folder+"/i386-pc/normal.mod").isEmpty() &&
            !find(root,folder+"/grub.cfg").isEmpty()) return "/"+folder;
    return {};
}

inline QByteArray grubCore(const Plan &p, const QString &dir, const QString &prefix,bool generate=true)
{
    QString path=p.assets+"/grub2/core.img";
    if (generate && QFileInfo::exists("/usr/lib/grub/i386-pc/normal.mod") &&
        !QStandardPaths::findExecutable("grub-mkimage").isEmpty()) {
        path=dir+"/core.img";
        run("grub-mkimage",{"-O","i386-pc","-p","(hd0,msdos1)"+prefix,"-o",path,
            "biosdisk","part_msdos","fat","ntfs","ntfscomp","ext2","normal","configfile",
            "linux","echo","sleep","test","search","search_fs_file","search_fs_uuid","search_label"});
    } else require(prefix!="/boot/grub2","grub-mkimage");
    QFile file(path);
    require(file.open(QIODevice::ReadOnly) && file.size()>0 && file.size()<=MiB-512,"SBR");
    return file.readAll();
}

inline QList<QPair<qint64,QByteArray>> persistencePatches(const Plan &p)
{
    QList<QPair<qint64,QByteArray>> patches;
    const auto size=QFileInfo(p.input).size();
    for (QString path : {"boot/grub/config.cfg","boot/grub/grub.cfg","boot/grub/loopback.cfg","boot/grub2/grub.cfg","isolinux/live.cfg",
                         "isolinux/txt.cfg","isolinux/isolinux.cfg","syslinux/live.cfg","syslinux/syslinux.cfg",
                         "boot/isolinux/live.cfg","boot/isolinux/txt.cfg","boot/isolinux/isolinux.cfg",
                         "efi/boot/grub.cfg","grub.cfg","isolinux.cfg","syslinux.cfg"}) {
        QList<QPair<qint64,qint64>> spans;
        qint64 bytes=0;
        if (!iso9660Extents(p.input,path,spans,&bytes) || spans.isEmpty() || bytes<=0 ||
            bytes>MiB || spans.size()+patches.size()>16) continue;
        QByteArray cfg;
        if (!isoRead(p.input,spans,0,bytes,cfg)) continue;
        auto updated=persistenceConfig(cfg,p.casper);
        if (updated.isEmpty()) continue;
        auto pending=patches;
        qint64 at=0;
        for (const auto &span : spans) {
            const auto start=span.first, length=span.second;
            if (start<32768 || length<=0 || length>size-start || length>bytes-at ||
                std::any_of(pending.cbegin(),pending.cend(),[&](const auto &other) {
                    return other.first<start+length && start<other.first+other.second.size();
                })) break;
            pending.append({start,updated.mid(at,length)});
            at+=length;
        }
        if (at==bytes) patches=pending;
    }
    return patches;
}

inline void populateLive(Plan &p,const QString &root,const QString &label,
    const std::function<void(int)> &progress,const QString &scratch={})
{
    Plan files=p;
    files.mode=Uefi;
    files.uefiValidation=false;
    populate(files,root,label,false,progress,scratch);
    require(!find(root,p.casper?"casper":"live").isEmpty(),"MSG_076");
    if (p.casper) {
        const auto folder=find(root,"casper");
        const auto initrds=QDir(folder).entryList({"initrd","initrd.*","initrd-*"},QDir::Files|QDir::NoSymLinks);
        require(!initrds.isEmpty() && initrds.size()<=8,"MSG_076");
        for (const auto &name : initrds) {
            QFile initrd(folder+"/"+name);
            require(initrd.size()>0 && initrd.size()<=256*MiB && initrd.open(QIODevice::ReadOnly),"MSG_064");
            const auto detected=casperInitrd(initrd.read(256*MiB));
            require(!detected.isEmpty() && (p.casperLabel.isEmpty() || p.casperLabel==detected),
                QStringLiteral("Unknown or conflicting Casper persistence labels in initramfs"));
            p.casperLabel=detected;
        }
    }
    configureExtractedPersistence(root,p.casper);
    if (p.uefiValidation) validateMedia(files,root);
}

inline void build(Plan p,const QString &dir)
{
    QString disk=dir+"/disk.img", part=dir+"/volume", root=dir+"/files";
    require(p.size>=8*MiB && (p.mode==Portable || QDir().mkdir(root)),"MSG_060");
    if (p.mode==Compressed) {
        expandImage(p,disk);
        return;
    }
    const quint64 sector=p.sector;
    const bool extractedLive=p.extractedPersistence();
    if (extractedLive) {
        require(p.gpt && p.persistence>=256*MiB && p.persistence%MiB==0 &&
            p.persistence<p.size,"MSG_089");
        require(p.fs=="FAT32" || p.fs=="NTFS","MSG_060");
    }
    bool ext=p.fs.startsWith("ext"), fat=p.fs.startsWith("FAT");
    const bool ntfsEsp=p.fs=="NTFS" && (p.mode==Windows || p.mode==Uefi || p.mode==UefiNtfs || extractedLive);
    const bool exfatEsp=p.fs=="exFAT" && p.mode==UefiNtfs;
    require(sector==512 || (sector==4096 && native4k(p.mode) && !p.oldBios &&
        (p.mode==Format || (!p.gpt && bios4k(p.mode) && (fat || p.mode==Grub2)) || (p.gpt && (fat || ntfsEsp || exfatEsp)))),"MSG_052");
    require(p.size%sector==0 && (!p.cluster || (p.cluster>=int(sector) &&
        (p.cluster & (p.cluster-1))==0)),"MSG_060");
    const quint64 alignment=MiB/sector;
    QString label=p.label.trimmed();
    if (fat || p.fs=="NTFS" || p.fs=="exFAT") {
        // ToValidLabel() from format.c.
        bool bFAT=fat || p.fs=="exFAT";
        QString clean;
        const QString unauthorized="*?,;:/\\|+=<>[]\"";
        for (QChar c : label) {
            if (bFAT && c.unicode()>=0x80) { clean+='_'; continue; }
            if (bFAT && unauthorized.contains(c)) continue;
            if (c=='\t' || c=='.') { clean+='_'; continue; }
            clean+=bFAT ? c.toUpper() : c;
        }
        label=clean;
        if (bFAT) {
            if (label.size()>11) label.truncate(11);
            int underscores=label.count('_');
            if (label.size()<2*underscores) {
                static const char *units[]={"bytes","KB","MB","GB","TB","PB"};
                double hr=double(p.size);
                int suffix=0;
                while (suffix<5 && hr>=1024.0) { hr/=1024.0; suffix++; }
                QString sizeLabel;
                if (suffix==0) sizeLabel=QString("%1 %2").arg(int(hr)).arg(units[0]);
                else {
                    bool roundUp=(hr*10.0-std::floor(hr)*10.0)<0.5;
                    sizeLabel=QString::number(hr,'f',roundUp?0:1)+" "+units[suffix];
                }
                label=sizeLabel.replace('.','_');
            }
        }
    }
    require(!label.isEmpty() && label.size()<=32,"MSG_057");
    if (p.mode==Portable) {
        portable(p,root,dir);
        return;
    }
    require(!p.superFloppy || (p.mode==Format && !p.gpt),"MSG_060");
    require(!biosOnly(p.mode) || !p.gpt,"MSG_060");
    require(p.gpt || p.superFloppy || quint64(p.size)/sector<=(1ULL<<32),"MSG_060");
    create(disk,p.size);
    Size offset=MiB;
    if (p.mode==Persistent && !extractedLive) {
        QFile iso(p.input);
        require(iso.open(QIODevice::ReadOnly),"MSG_064");
        auto header=iso.read(1024);
        require(header.size()==1024 && header.mid(510,2)==QByteArray::fromHex("55aa"),"MSG_081");
        const bool gpt=header.mid(512,8)=="EFI PART";
        offset=((iso.size()+MiB-1)/MiB)*MiB;
        Size available=p.size-offset-(gpt?MiB:0);
        Size length=p.persistence?p.persistence:available;
        require(length>=256*MiB && length<=available && (gpt || p.size<=2LL*1024*1024*MiB),"MSG_089");
        overlay(disk,p.input,0);
        if (gpt)
            run("/usr/sbin/sfdisk",{"--no-reread","--no-tell-kernel","--relocate","gpt-bak-std",disk});
        run("/usr/sbin/sfdisk",{"--append","--no-reread","--no-tell-kernel","--wipe","never",disk},
            "start="+QByteArray::number(offset/512)+", size="+QByteArray::number(length/512)+
            (gpt?", type=linux\n":", type=83\n"));
        // src/iso.c: insert the Debian Live option. Preserve the ISO extent
        // length and edit only the generated disk, never the source ISO.
        for (const auto &patch : persistencePatches(p)) {
            QFile out(disk);
            require(out.open(QIODevice::ReadWrite) && out.seek(patch.first) &&
                out.write(patch.second)==patch.second.size() && out.flush(),"MSG_065");
        }
        create(part,length);
        if (!p.casper) save(root+"/persistence.conf","/ union\n");
        run("/usr/sbin/mkfs.ext4",{"-F","-L",p.casper?(p.casperLabel=="writable"?"writable":"casper-rw"):"persistence","-d",root,part});
        overlay(disk,part,offset);
        return;
    }
    bool ntPopulate=p.fs=="NTFS" && (p.mode==Windows || p.mode==Uefi || p.mode==Grub4Dos || p.mode==Syslinux6 || extractedLive);
    require(!p.dualWindows || (p.mode==Windows && !p.gpt &&
        (p.fs=="FAT32" || p.fs=="NTFS")),"MSG_060");
    bool ntBoot=p.mode==UefiNtfs || (ntPopulate && (p.gpt || p.mode==Uefi || p.dualWindows));
    bool compat=!p.gpt && p.oldBios && !ntBoot && (p.mode==Windows || biosOnly(p.mode));
    quint64 totalSec=quint64(p.size)/sector, mainStart=alignment, extraStart=0, extraSec=0;
    if (!p.gpt && p.oldBios) {
        // Old BIOS fixes: partition starts at twice the track size, aligned to the cluster size.
        quint64 track=63ULL*512, cluster=p.cluster>0?quint64(p.cluster):512ULL;
        if (cluster<512) cluster=512;
        mainStart=2*((track+cluster-1)/cluster)*cluster/512;
    }
    if (compat) {
        extraSec=63;
        extraStart=((totalSec-extraSec)/63)*63;
    }
    quint64 limit=compat?extraStart:(p.gpt?totalSec-33:totalSec);
    const quint64 ntSec=ntBoot?uefiNtfsEspSize(p.sector)/sector:0;
    const quint64 persistSec=extractedLive?p.persistence/sector:0;
    require(limit>mainStart+ntSec+persistSec+63,"MSG_060");
    quint64 mainSec=compat ? ((limit-mainStart)/63)*63 : ((limit-mainStart-ntSec-persistSec)/alignment)*alignment;
    Size length=Size(mainSec*sector);
    if (extractedLive) {
        p.cluster=clusterSizes(p.fs,length,p.sector).preferred;
        require(length>=320*MiB && p.cluster,"MSG_089");
    }
    offset=Size(mainStart*sector);
    QByteArray type=p.gpt ? (ext?"linux":(p.mode==Format || ntBoot)?"uefi-data":"uefi") :
                    (ext?"83":p.fs=="FAT32"?"c":p.fs=="FAT16"?"e":"7");
    if (type=="uefi-data") type="EBD0A0A2-B9E5-4433-87C0-68B6B72699C7";
    if (p.superFloppy) {
        mainStart=0;
        offset=0;
        length=p.size;
    } else if (!p.gpt) {
        // Write the MBR partition table directly, so old-BIOS alignment and the one-track
        // BIOS Compatibility partition (type 0xea) match Rufus exactly.
        QFile image(disk);
        require(image.open(QIODevice::ReadWrite),"MSG_064");
        QByteArray mbr(512,0);
        auto chs=[&](int pos,quint64 lba) {
            quint64 cylinder=lba/(255*63), head=(lba/63)%255, sector=lba%63+1;
            if (cylinder>1023) { cylinder=1023; head=254; sector=63; }
            mbr[pos]=char(head);
            mbr[pos+1]=char(sector|((cylinder>>2)&0xC0));
            mbr[pos+2]=char(cylinder&0xFF);
        };
        int index=0;
        auto addEntry=[&](quint64 start,quint64 size,quint8 partitionType,bool boot) {
            int pos=446+index*16;
            mbr[pos]=boot?char(0x80):char(0);
            chs(pos+1,start);
            mbr[pos+4]=char(partitionType);
            chs(pos+5,start+size-1);
            quint32 lba=quint32(start), sectors=quint32(size);
            for (int i=0;i<4;i++) {
                mbr[pos+8+i]=char((lba>>(8*i))&0xFF);
                mbr[pos+12+i]=char((sectors>>(8*i))&0xFF);
            }
            index++;
        };
        addEntry(mainStart,mainSec,quint8(type.toUInt(nullptr,16)),p.mode!=Format);
        if (ntBoot) addEntry(mainStart+mainSec,ntSec,0xef,false);
        if (compat) addEntry(extraStart,extraSec,0xea,false);
        mbr[510]=char(0x55); mbr[511]=char(0xAA);
        require(image.seek(0) && image.write(mbr)==512 && image.flush(),"MSG_065");
    } else {
        QByteArray layout="label: gpt\n";
        layout+="start="+QByteArray::number(mainStart)+", size="+QByteArray::number(mainSec)+", type="+type;
        if (ntBoot)
            layout+="\nstart="+QByteArray::number(mainStart+mainSec)+", size="+
                QByteArray::number(ntSec)+", type=uefi";
        if (extractedLive)
            layout+="\nstart="+QByteArray::number(mainStart+mainSec+ntSec)+", size="+
                QByteArray::number(persistSec)+", type=linux";
        QStringList args={"--no-reread","--no-tell-kernel"};
        if (sector!=512) args<<"--sector-size"<<QString::number(sector);
        run("/usr/sbin/sfdisk",args<<disk,layout+"\n");
    }
    if (p.fs=="ReFS") {
        require(p.mode==Format && p.gpt && sector==512 && !p.superFloppy && !p.oldBios,"MSG_052");
        formatRefs(p,disk,dir);
        return;
    }
    auto populateVolume=[&] {
        if (extractedLive) {
            populateLive(p,root,label,[](int) {});
        } else populate(p,root,label);
    };
    create(part,length);
    if (fat) {
        QStringList args={"-F",p.fs.mid(3),"-h",QString::number(mainStart),"-g","255/63","-n",label};
        args<<"-S"<<QString::number(sector);
        if (p.cluster) args<<"-s"<<QString::number(p.cluster/sector);
        args<<part;
        if (p.largeFat && p.fs=="FAT32") {
            QFile file(part);
            require(file.open(QIODevice::ReadWrite) && largeFat32(file.handle(),length/sector,mainStart,
                sector,p.cluster,label.toLatin1().constData(),[] { return cancelled.load()?1:0; }),"MSG_052");
        } else run("/usr/sbin/mkfs.fat",args);
        populateVolume();
        for (auto &entry : QDir(root).entryList(QDir::AllEntries|QDir::Hidden|QDir::NoDotAndDotDot))
            run("mcopy",{"-s","-i",part,root+"/"+entry,"::/"});
        if (!p.gpt && (p.mode==FreeDos || p.mode==MsDos || p.mode==ReactOS || p.dualWindows))
            boot(part,p.mode,p.fs=="FAT16");
        run("/usr/sbin/fsck.fat",{"-n",part});
    } else if (ext) {
        QStringList args={"-F","-L",label};
        if (sector==4096) args<<"-b"<<"4096";
        run("/usr/sbin/mkfs."+p.fs,args<<part);
    } else if (p.fs=="NTFS") {
        QStringList args={"-F","-Q","-s",QString::number(sector),"-p",QString::number(mainStart),"-L",label};
        if (p.cluster) args<<"-c"<<QString::number(p.cluster);
        if (!p.ntfsIndex) args<<"-I";
        if (p.ntfsCompress && p.cluster<=4096) args<<"-C";
        run("/usr/sbin/mkfs.ntfs",args<<part);
        if (ntPopulate) {
            populateVolume();
            QString archive=dir+"/tree.wim";
            run("wimlib-imagex",{"capture",root,archive,"--compress=none"});
            run("wimlib-imagex",{"apply",archive,"1",part});
            if (!p.gpt && p.mode==Windows) {
                #include "../ms-sys/inc/br_ntfs_0x0.h"
                #include "../ms-sys/inc/br_ntfs_0x54.h"
                QFile nt(part);
                require(nt.open(QIODevice::ReadWrite) &&
                    nt.write(reinterpret_cast<const char*>(br_ntfs_0x0),sizeof br_ntfs_0x0)==sizeof br_ntfs_0x0 &&
                    nt.seek(0x54) &&
                    nt.write(reinterpret_cast<const char*>(br_ntfs_0x54),sizeof br_ntfs_0x54)==sizeof br_ntfs_0x54 &&
                    nt.flush(),"NTFS PBR");
            }
        } else if (p.autorun) {
            populate(p,root,label);
            for (QString file : {"autorun.inf","rufus.ico"})
                run("/usr/sbin/ntfscp",{part,root+"/"+file,"/"+file});
        }
    } else if (p.fs=="UDF") {
        require(p.mode==Format,"MSG_092");
        run("/usr/sbin/mkudffs",{"--blocksize="+QString::number(sector),"--media-type=hd","--udfrev=2.01","--label="+label,part});
    } else if (p.fs=="exFAT") {
        QStringList args={"-L",label};
        if (sector!=512) args<<"-s"<<QString::number(sector);
        if (p.cluster) args<<"-c"<<QString::number(p.cluster);
        run("/usr/sbin/mkfs.exfat",args<<part);
    } else throw QString("MSG_092");
    if (p.mode==Syslinux4 || p.mode==Syslinux6 || p.mode==Isolinux) {
        const bool v6=p.mode==Syslinux6 || (p.mode==Isolinux && p.isoSyslinux==6);
        QString base=p.assets+(v6?"/syslinux/ldlinux_v6":"/syslinux/ldlinux_v4");
        QString installer=qEnvironmentVariable("FUSCUS_APPDIR")+"/usr/lib/fuscus/fuscus-syslinux";
        if (p.assets==QDir::currentPath()+"/res") installer=QDir::currentPath()+"/fuscus-syslinux";
        QStringList args={part,base+".sys",base+".bss"};
        if (p.fs=="NTFS") {
            run("ntfscluster",{"-F","/ldlinux.sys",part},{},dir+"/ldlinux.map");
            args<<dir+"/ldlinux.map";
        }
        run(installer,args);
        if (p.mode==Isolinux) {
            // This tree was created by build() and is already on the FAT image.
            require(QDir(root).removeRecursively(),"MSG_074");
        }
    }
    if (ntBoot) {
        const QString loader=p.assets+"/uefi/uefi-ntfs.img";
        require(QFileInfo(loader).size()==MiB,"UEFI:NTFS");
        if (sector==4096) {
            // Keep the signed EFI binaries byte-for-byte while changing the FAT geometry.
            const auto esp=dir+"/esp.img", efiTree=dir+"/uefi-ntfs";
            require(QDir().mkdir(efiTree),"MSG_065");
            run("mcopy",{"-s","-i",loader,"::/EFI",efiTree});
            const auto efi=find(efiTree,"EFI");
            require(!efi.isEmpty() && !find(efiTree,"EFI/BOOT").isEmpty(),"UEFI:NTFS");
            create(esp,uefiNtfsEspSize(p.sector));
            run("/usr/sbin/mkfs.fat",{"-F","32","-S","4096","-s","1","-n","RUFUS_BOOT",esp});
            run("mcopy",{"-s","-i",esp,efi,"::/"});
            run("/usr/sbin/fsck.fat",{"-n",esp});
            overlay(disk,esp,offset+length);
        } else overlay(disk,loader,offset+length);
    }
    const QString grubPrefix=!p.gpt && p.mode==Uefi ? isoGrubPrefix(root) : QString();
    const bool grubIso=!grubPrefix.isEmpty();
    if (!p.gpt && (p.mode==Windows || biosOnly(p.mode) || grubIso)) {
        // WriteMBR / WriteSBR, src/format.c. Keep partition records intact.
        #include "../ms-sys/inc/mbr_win7.h"
        #include "../ms-sys/inc/mbr_rufus.h"
        #include "../ms-sys/inc/mbr_reactos.h"
        #include "../ms-sys/inc/mbr_syslinux.h"
        #include "../ms-sys/inc/mbr_grub2.h"
        #include "../ms-sys/inc/mbr_grub.h"
        QFile f(disk);
        require(f.open(QIODevice::ReadWrite),"MBR");
        auto put=[&](const auto &bytes) {
            int n=qMin(440,int(sizeof bytes));
            require(f.write(reinterpret_cast<const char*>(bytes),n)==n,"MBR");
        };
        if (sector==4096) {
            require(bios4k(p.mode),"MBR");
            require(p.size<=0xffffffffLL*512 && f.seek(4096) &&
                f.write(reinterpret_cast<const char *>(edd4k),4096)==4096 && f.seek(0),"SBR");
            put(mbr4k);
            if (p.mode==Grub2) {
                auto core=grubCore(p,dir,"/boot/grub");
                const int blocks=(core.size()+4095)/4096;
                require(core.size()>512 && blocks<=112 && (blocks+2)*4096<=offset,"SBR");
                core.append(QByteArray(blocks*4096-core.size(),0));
                require(f.seek(436) && f.putChar(char(blocks)) && f.seek(8192) &&
                    f.write(core)==core.size(),"SBR");
            }
        } else if (p.mode==Syslinux4 || p.mode==Syslinux6 || p.mode==Isolinux) put(mbr_syslinux_0x0);
        else if (p.mode==ReactOS) put(mbr_reactos_0x0);
        else if (p.mode==Grub2 || grubIso || p.mode==Grub4Dos) {
            bool grub2=p.mode==Grub2 || grubIso;
            if (grub2) put(mbr_grub2_0x0); else put(mbr_grub_0x0);
            QByteArray bytes;
            if (grub2) {
                bytes=grubCore(p,dir,grubIso?grubPrefix:QStringLiteral("/boot/grub"),offset>=MiB);
            } else {
                QFile sbr(p.assets+"/grub/grldr.mbr");
                require(sbr.open(QIODevice::ReadOnly) && sbr.seek(512),"SBR");
                bytes=sbr.readAll();
            }
            require(!bytes.isEmpty() && bytes.size()<=offset-512 && f.seek(512) &&
                    f.write(bytes)==bytes.size(),"SBR");
        } else if (p.rufusMbr) put(mbr_rufus_0x0);
        else put(mbr_win7_0x0);
        require(f.flush(),"MBR");
    }
    overlay(disk,part,offset);
    if (extractedLive) {
        const auto staging=dir+"/persistence", image=dir+"/persistence.img";
        require(QDir().mkdir(staging),"MSG_065");
        if (!p.casper) save(staging+"/persistence.conf","/ union\n");
        create(image,p.persistence);
        run("/usr/sbin/mkfs.ext4",{"-F","-b","4096","-L",
            p.casper?QString::fromLatin1(p.casperLabel):QStringLiteral("persistence"),"-d",staging,image});
        overlay(disk,image,offset+length+Size(ntSec*sector));
    }
}

#include "virtual-disk.h"
inline QString prepare(const Plan &p, const QString &dir)
{
    try { build(p,dir); return {}; }
    catch (const QString &error) { return error; }
}
}
