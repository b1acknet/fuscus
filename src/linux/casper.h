// SPDX-License-Identifier: GPL-3.0-or-later
// Inspect literal defaults only. Never source scripts from the boot image.
inline QByteArray casperDefault(const QByteArray &script,const QByteArray &config,const QByteArray &helpers={})
{
    QByteArray label;
    for (const auto &text : {script,config}) {
        for (auto line : text.split('\n')) {
            line=line.split('#').first().simplified();
            if (line.startsWith("export ")) line.remove(0,7);
            if (!line.startsWith("root_persistence=")) continue;
            line.remove(0,17);
            if (line.size()>=2 && (line.front()=='"' || line.front()=='\'') &&
                line.back()==line.front()) line=line.mid(1,line.size()-2);
            // Accept only literal shell defaults. Never expand substitutions.
            if (line.startsWith("${root_persistence:-") && line.endsWith('}')) {
                if (!label.isEmpty()) continue;
                line=line.mid(20,line.size()-21);
            }
            if (line!="casper-rw" && line!="writable") return {};
            label=line;
        }
    }
    if (script.isEmpty()) return {};
    if (!label.isEmpty()) return label;
    // Ubuntu's helper prefers writable unless only the old label exists.
    // Match that branch literally. Never evaluate code from an initramfs.
    const auto code=helpers.simplified();
    if (script.contains("$(root_persistence_label)") &&
        code.contains("root_persistence_label () {") &&
        code.contains("if [ ! -e \"/dev/disk/by-label/writable\" ] && [ -e \"/dev/disk/by-label/casper-rw\" ]; then root_persistence=casper-rw else root_persistence=writable fi"))
        return "writable";
    return {};
}

inline QByteArray casperInitrd(const QByteArray &data)
{
    // Linux allows uncompressed early microcode archives before the main CPIO.
    qsizetype at=0;
    quint64 expanded=0;
    QByteArray script,config,helpers;
    for (int part=0;part<=8;++part) {
        while (at<data.size() && !data.at(at)) ++at;
        if (at==data.size()) return casperDefault(script,config,helpers);
        if (part==8) return {};
        std::unique_ptr<archive,decltype(&archive_read_free)> reader(archive_read_new(),archive_read_free);
        if (!reader || archive_read_support_format_cpio(reader.get())!=ARCHIVE_OK) return {};
        const auto magic=data.mid(at,6);
        int status=ARCHIVE_OK;
        if (magic.startsWith(QByteArray::fromHex("1f8b"))) status=archive_read_support_filter_gzip(reader.get());
        else if (magic.startsWith(QByteArray::fromHex("28b52ffd"))) status=archive_read_support_filter_zstd(reader.get());
        else if (magic.startsWith(QByteArray::fromHex("04224d18")) ||
                 magic.startsWith(QByteArray::fromHex("02214c18"))) status=archive_read_support_filter_lz4(reader.get());
        else if (magic.startsWith(QByteArray::fromHex("fd377a585a00"))) status=archive_read_support_filter_xz(reader.get());
        else if (magic.startsWith("BZh")) status=archive_read_support_filter_bzip2(reader.get());
        else if (magic.startsWith(QByteArray::fromHex("5d00"))) status=archive_read_support_filter_lzma(reader.get());
        else if (magic!="070701" && magic!="070702" && magic!="070707") return {};
        if (status!=ARCHIVE_OK || archive_read_open_memory(reader.get(),data.constData()+at,
            data.size()-at)!=ARCHIVE_OK) return {};
        archive_entry *entry=nullptr;
        for (int index=0;;++index) {
            if (index>=100000 || cancelled) return {};
            status=archive_read_next_header(reader.get(),&entry);
            if (status==ARCHIVE_EOF) break;
            if (status!=ARCHIVE_OK || archive_entry_size(entry)<0) return {};
            const auto size=archive_entry_size(entry);
            if (quint64(size)>1024*MiB-expanded) return {};
            expanded+=size;
            auto name=QByteArray(archive_entry_pathname(entry));
            if (name.startsWith("./")) name.remove(0,2);
            if (name!="scripts/casper" && name!="scripts/casper-helpers" && name!="etc/casper.conf") continue;
            if (size>MiB || archive_entry_filetype(entry)!=AE_IFREG ||
                archive_entry_hardlink(entry) || archive_entry_symlink(entry)) return {};
            QByteArray bytes(size,Qt::Uninitialized);
            if (archive_read_data(reader.get(),bytes.data(),size)!=size || bytes.contains('\0')) return {};
            (name=="scripts/casper"?script:name=="scripts/casper-helpers"?helpers:config)=bytes;
        }
        const auto used=archive_filter_bytes(reader.get(),-1);
        if (used<=0 || used>data.size()-at) return {};
        at+=used;
    }
    return {};
}

inline QByteArray casperIsoLabel(const QString &path,const QByteArray &listing={})
{
    QStringList names={"initrd","initrd.lz","initrd.gz","initrd.xz","initrd.zst","initrd.lz4"};
    static const QRegularExpression member(R"(^casper/(initrd[.-][a-z0-9_.+-]{1,96})$)");
    for (const auto &line : listing.split('\n')) {
        const auto name=member.match(QString::fromLatin1(line.simplified().split(' ').value(5))).captured(1);
        if (!name.isEmpty() && !names.contains(name)) names<<name;
        if (names.size()>14) return {};
    }
    QByteArray label;
    qint64 remaining=512*MiB;
    for (const auto &file : names) {
        QList<QPair<qint64,qint64>> spans;
        qint64 size=0;
        if (!isoExtents(path,QStringLiteral("casper/")+file,spans,&size)) continue;
        QByteArray data;
        if (size<=0 || size>256*MiB || size>remaining || !isoRead(path,spans,0,size,data)) return {};
        remaining-=size;
        const auto detected=casperInitrd(data);
        if (detected.isEmpty() || (!label.isEmpty() && detected!=label)) return {};
        label=detected;
    }
    return label;
}
