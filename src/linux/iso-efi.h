// SPDX-License-Identifier: GPL-3.0-or-later
// See src/iso.c, HAS_EFI_IMG and the Mint broken bootx64.efi workaround.
// Ask 7-Zip for exact members on stdout. Never extract FAT paths directly.
inline QMap<QString,QByteArray> readEfiVolume(const QString &fat)
{
    QTemporaryDir tmp;
    require(tmp.isValid(),"MSG_065");
    const auto listing=tmp.filePath("list");
    run("7z",{"l","-tFAT","-slt","-ba","--",fat},{},listing,MiB);
    QFile list(listing);
    require(list.size()<=MiB && list.open(QIODevice::ReadOnly),"MSG_064");
    QMap<QString,QByteArray> files;
    static const QRegularExpression safe(
        R"(^efi/(?:[a-z0-9_+-][a-z0-9_.+ -]{0,100}/){0,6}[a-z0-9_+-][a-z0-9_.+ -]{0,100}\.(?:efi|cfg|conf|csv|mod|lst|pf2|bmp|png)$)");
    static const QRegularExpression fallback(R"(^efi/boot/boot(x64|ia32|arm|aa64|riscv64|loongarch64)\.efi$)");
    QString path;
    bool boot=false;
    qint64 total=0;
    while (!list.atEnd()) {
        const auto line=list.readLine().trimmed();
        if (line.startsWith("Path = ")) path=QString::fromUtf8(line.mid(7));
        if (!line.startsWith("Size = ") || path.isEmpty()) continue;
        const auto key=path.toLower();
        if (!safe.match(key).hasMatch()) continue;
        const auto size=line.mid(7).toLongLong();
        if (!size) continue;
        require(size>0 && size<=64*MiB && total+size<=128*MiB && !files.contains(key) &&
            files.size()<128 && !key.contains("./") && !key.contains(" /"),"MSG_081");
        const auto target=tmp.filePath(QString::number(files.size()));
        run("7z",{"x","-so","-spd","-tFAT","--",fat,path},{},target,size);
        QFile file(target);
        require(file.size()==size && file.open(QIODevice::ReadOnly),"MSG_064");
        const auto bytes=file.read(size);
        require(bytes.size()==size,"MSG_064");
        const auto match=fallback.match(key);
        if (match.hasMatch()) {
            require(efiArchitecture(target)==match.captured(1),"MSG_081");
            boot=true;
        }
        files.insert(key,bytes);
        total+=size;
        path.clear();
    }
    if (!boot) return {};
    return files;
}

// Keep the on-disk envelope independent of the in-memory EFI file budget.
constexpr qint64 maxEfiContainer=512*MiB;

inline void copyEfiSpan(QFile &source,qint64 start,qint64 length,const QString &path)
{
    QFile out(path);
    require(length>0 && length<=maxEfiContainer && start>=0 &&
        start<=source.size()-length && source.seek(start) && out.open(QIODevice::WriteOnly|QIODevice::NewOnly),"MSG_065");
    while (length) {
        require(!cancelled,"MSG_211");
        const auto count=qMin<qint64>(length,MiB);
        const auto chunk=source.read(count);
        require(chunk.size()==count && out.write(chunk)==count,"MSG_064");
        length-=count;
    }
    require(out.flush(),"MSG_065");
}

inline QList<QPair<qint64,qint64>> efiPartitions(const QByteArray &mbr,qint64 available)
{
    QList<QPair<qint64,qint64>> parts;
    if (mbr.size()<512 || le16(mbr,510)!=0xaa55) return parts;
    for (bool esp : {true,false}) {
        for (int i=446;i<510;i+=16) {
            const auto type=quint8(mbr[i+4]);
            if ((type==0xef)!=esp || (quint8(mbr[i])&0x7f)) continue;
            if (!esp && type!=1 && type!=4 && type!=6 && type!=11 && type!=12 && type!=14) continue;
            const qint64 start=512LL*le32(mbr,i+8), length=512LL*le32(mbr,i+12);
            if (start && length && length<=maxEfiContainer && start<=available-length)
                parts.append({start,length});
        }
    }
    return parts;
}

// See libcdio/iso9660/iso9660_fs.c. A boot image may have no ISO
// directory entry and a load count of 0 or 1. Bound the actual FAT volume
// by its BPB and the nearest following image, not the initial load count.
inline QList<QPair<qint64,qint64>> elToritoFatVolumes(const QString &iso)
{
    QList<QPair<qint64,qint64>> volumes;
    QFile f(iso);
    if (!f.open(QIODevice::ReadOnly)) return {};
    QMap<qint64,int> starts;
    for (int sector=16;sector<64 && !cancelled;++sector) {
        if (!f.seek(sector*2048)) break;
        const auto record=f.read(2048);
        if (record.size()!=2048) break;
        if (record.mid(1,5)!="CD001") continue;
        if (quint8(record[0])==255) break;
        if (record[0]!=0 || record.mid(7,23)!="EL TORITO SPECIFICATION") continue;
        const qint64 catalog=2048LL*le32(record,71);
        if (!catalog || !f.seek(catalog)) continue;
        const auto entries=f.read(32*1024);
        if (entries.size()<64 || entries[0]!=1 || le16(entries,30)!=0xaa55) continue;
        quint16 sum=0;
        for (int i=0;i<32;i+=2) sum+=le16(entries,i);
        if (sum) continue;
        bool efi=quint8(entries[1])==0xef;
        int left=1;
        for (int at=32;at+32<=entries.size() && starts.size()<128;at+=32) {
            const auto id=quint8(entries[at]);
            if (id==0x90 || id==0x91) {
                efi=quint8(entries[at+1])==0xef;
                left=le16(entries,at+2);
                continue;
            }
            if (id==0x44) continue; // Section entry extension
            if (left<=0) break;
            --left;
            if (id!=0x88) continue;
            const qint64 offset=2048LL*le32(entries,at+8);
            if (offset<32768 || offset>f.size()-512) continue;
            const int kind=quint8(entries[at+1])&15;
            starts[offset]|=efi?(kind==0?1:kind==4?2:0):0;
        }
    }
    for (auto it=starts.cbegin();it!=starts.cend() && volumes.size()<8;++it) {
        if (!it.value() || !f.seek(it.key())) continue;
        auto next=it;
        ++next;
        const qint64 limit=next==starts.cend()?f.size():next.key();
        QList<QPair<qint64,qint64>> candidates;
        if (it.value()&1) candidates.append({0,limit-it.key()});
        if (it.value()&2) candidates+=efiPartitions(f.read(512),limit-it.key());
        for (const auto &part : candidates) {
            if (volumes.size()>=8 || cancelled) break;
            const auto offset=it.key()+part.first;
            if (!f.seek(offset)) continue;
            const auto bpb=f.read(512);
            if (bpb.size()!=512 || le16(bpb,510)!=0xaa55) continue;
            const int sector=le16(bpb,11),cluster=quint8(bpb[13]);
            if (sector<512 || sector>4096 || (sector&(sector-1)) || !cluster || (cluster&(cluster-1))) continue;
            const qint64 sectors=le16(bpb,19)?le16(bpb,19):le32(bpb,32);
            if (sectors && sectors*sector<=maxEfiContainer && sectors*sector<=part.second)
                volumes.append({offset,sectors*sector});
        }
    }
    return volumes;
}

inline QMap<QString,QByteArray> readEfiFat(const QString &iso,const QString &member)
{
    QTemporaryDir tmp;
    require(tmp.isValid(),"MSG_065");
    const auto fat=tmp.filePath("esp.img");
    run("7z",{"x","-so","-spd","-ssc-","--",iso,member},{},fat,maxEfiContainer);
    QFile hdd(fat);
    require(hdd.size()>=512 && hdd.size()<=maxEfiContainer && hdd.open(QIODevice::ReadOnly),"MSG_081");
    const auto mbr=hdd.read(512);
    require(mbr.size()==512,"MSG_064");
    if (!member.endsWith("boot-harddisk.img",Qt::CaseInsensitive)) {
        try {
            const auto files=readEfiVolume(fat);
            if (!files.isEmpty()) return files;
        } catch (const QString &) {
            if (cancelled) throw;
        }
    }
    // Lenovo-style emulated HDD: prefer partition type EF, then other FAT
    // candidates. A vendor diagnostics partition can precede the actual ESP.
    for (const auto &span : efiPartitions(mbr,hdd.size())) {
        if (cancelled) break;
        QTemporaryDir scratch(tmp.filePath("part-XXXXXX"));
        require(scratch.isValid(),"MSG_065");
        const auto part=scratch.filePath("volume.img");
        try {
            copyEfiSpan(hdd,span.first,span.second,part);
            const auto files=readEfiVolume(part);
            if (!files.isEmpty()) return files;
        } catch (const QString &) {
            if (cancelled) throw;
        }
    }
    return {};
}

inline QMap<QString,QByteArray> embeddedEfi(const QString &iso,const QByteArray &listing,bool brokenX64)
{
    static const QRegularExpression candidate(
        R"((?:^| )((?:[a-z0-9_.+-]+/)*(?:[a-z0-9_.+-]*efi[a-z0-9_.+-]*|esp|bootfat)\.(?:img|ima|fat|bin)|\[boot\]/(?:[0-9]+-)?boot-(?:noemul|harddisk)\.img)$)");
    QStringList members;
    for (const auto &line : listing.split('\n')) {
        const auto match=candidate.match(QString::fromUtf8(line.trimmed()));
        if (!match.hasMatch()) continue;
        const auto name=match.captured(1);
        if (name.contains("../") || members.contains(name)) continue;
        members.append(name);
        if (members.size()==8) break;
    }
    QMap<QString,QByteArray> combined;
    qint64 remaining=128*MiB;
    auto merge=[&](const QMap<QString,QByteArray> &files) {
        if (files.isEmpty()) return;
        bool compatible=true;
        qint64 extra=0;
        for (auto it=files.cbegin();it!=files.cend();++it) {
            const auto existing=combined.constFind(it.key());
            if (existing==combined.cend()) extra+=it.value().size();
            else if (*existing!=it.value()) compatible=false;
        }
        if (!compatible || extra>remaining) return;
        combined.insert(files);
        remaining-=extra;
    };
    for (const auto &member : members) {
        if (cancelled) break;
        try {
            merge(readEfiFat(iso,member));
        } catch (const QString &) {
            // A BIOS El Torito entry may precede the FAT image.
        }
    }
    if (combined.isEmpty() || (brokenX64 && !combined.contains("efi/boot/bootx64.efi"))) {
        QFile image(iso);
        if (image.open(QIODevice::ReadOnly)) {
            for (const auto &span : elToritoFatVolumes(iso)) {
                if (cancelled) break;
                QTemporaryDir tmp;
                if (!tmp.isValid() || !image.seek(span.first)) break;
                const auto fat=tmp.filePath("esp.img");
                try {
                    copyEfiSpan(image,span.first,span.second,fat);
                    merge(readEfiVolume(fat));
                } catch (const QString &) {
                    // Ignore an unreadable candidate and inspect the next one.
                }
            }
        }
    }
    if (brokenX64 && !combined.contains("efi/boot/bootx64.efi")) return {};
    return combined;
}

inline void mergeEfiFat(const QString &root,const QMap<QString,QByteArray> &files)
{
    for (auto it=files.cbegin();it!=files.cend();++it) {
        auto parts=it.key().split('/');
        const auto name=parts.takeLast();
        QString folder=root;
        for (const auto &part : parts) {
            auto child=find(folder,part);
            if (child.isEmpty()) {
                child=folder+"/"+part;
                require(QDir().mkdir(child),"MSG_065");
            }
            require(!QFileInfo(child).isSymLink() && QFileInfo(child).isDir(),"MSG_073");
            folder=child;
        }
        auto path=find(folder,name);
        if (!path.isEmpty()) {
            require(QFileInfo(path).isFile() && !QFileInfo(path).isSymLink(),"MSG_073");
            if (it.key()!="efi/boot/bootx64.efi" || QFileInfo(path).size()>=256) continue;
            require(QFile::remove(path),"MSG_065");
        } else path=folder+"/"+name;
        save(path,it.value());
    }
}
