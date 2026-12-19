// SPDX-License-Identifier: GPL-3.0-or-later
// Rock Ridge extraction onto filesystems that cannot store symbolic links.
inline void streamArchive(const Plan &p,const QString &root,
                           const std::function<void(int)> &progress,bool zip=false)
{
    std::unique_ptr<archive, decltype(&archive_read_free)> reader(archive_read_new(),archive_read_free);
    require(bool(reader),"MSG_064");
    if (zip) archive_read_support_format_zip(reader.get());
    else archive_read_support_format_iso9660(reader.get());
    if (!zip && !p.joliet)
        require(archive_read_set_options(reader.get(),"iso9660:!joliet")==ARCHIVE_OK,"MSG_081");
    if (!zip && !p.rockRidge)
        require(archive_read_set_options(reader.get(),"iso9660:!rockridge")==ARCHIVE_OK,"MSG_081");
    const auto source=QFile::encodeName(zip?p.extraZip:p.input);
    qint64 remaining=p.size;
    require(archive_read_open_filename(reader.get(),source.constData(),256*1024)==ARCHIVE_OK,"MSG_081");

    auto relative=[](QString name) {
        require(!name.isEmpty() && !name.startsWith('/') && !name.contains('\\'),"MSG_073");
        name=QDir::cleanPath(name);
        require(name!=".." && !name.startsWith("../"),"MSG_073");
        static const QRegularExpression invalid("[*?<>:|\"]");
        return name.replace(invalid,"_");
    };
    IsoAliases aliases;
    QList<QPair<QString,timespec>> directoryTimes;
    auto setTime=[](const QString &path,const timespec &mtime) {
        const timespec times[]={{0,UTIME_OMIT},mtime};
        require(!utimensat(AT_FDCWD,QFile::encodeName(path).constData(),times,AT_SYMLINK_NOFOLLOW),"MSG_065");
    };
    archive_entry *entry=nullptr;
    const qint64 imageSize=QFileInfo(p.input).size();
    int result;
    int previous=-1;
    QByteArray block(256*1024,Qt::Uninitialized);
    while ((result=archive_read_next_header(reader.get(),&entry))==ARCHIVE_OK) {
        require(!cancelled,"MSG_211");
        const char *name=archive_entry_pathname_utf8(entry);
        require(name,"MSG_073");
        const QString path=relative(QString::fromUtf8(name));
        if (zip) {
            require(!archive_entry_symlink(entry) && !archive_entry_hardlink(entry) &&
                (archive_entry_filetype(entry)==AE_IFREG || archive_entry_filetype(entry)==AE_IFDIR),"MSG_073");
            // An ISO may already have populated parent directories.
            QString parent=root;
            for (const auto &part : path.split('/')) {
                parent+="/"+part;
                require(!QFileInfo(parent).isSymLink(),"MSG_073");
            }
        }
        if (path==".") continue;
        const QString destination=root+"/"+path;
        require(QDir().mkpath(QFileInfo(destination).absolutePath()),"MSG_065");
        const char *link=archive_entry_symlink_utf8(entry);
        const char *hard=archive_entry_hardlink_utf8(entry);
        const auto kind=archive_entry_filetype(entry);
        const bool preserveTime=!zip && p.preserveIsoTimes && archive_entry_mtime_is_set(entry);
        const timespec mtime={archive_entry_mtime(entry),archive_entry_mtime_nsec(entry)};
        if (link || hard) {
            const QString target=QString::fromUtf8(link?link:hard);
            require(!target.isEmpty(),"MSG_073");
            auto resolved=isoAliasTarget(path,target,!link);
            static const QRegularExpression invalidTarget(R"re([*?<>:|"])re");
            resolved.replace(invalidTarget,"_");
            require(!aliases.contains(path),"MSG_073");
            aliases.insert(path,{resolved,link?target:QString()});
        } else if (kind==AE_IFDIR) {
            require(QDir().mkpath(destination),"MSG_065");
            if (preserveTime) directoryTimes.append({destination,mtime});
        } else {
            require(kind==AE_IFREG,"MSG_073");
            QFile output(destination);
            require(output.open(QIODevice::NewOnly|QIODevice::WriteOnly),"MSG_065");
            for (;;) {
                require(!cancelled,"MSG_211");
                const auto bytes=archive_read_data(reader.get(),block.data(),block.size());
                require(bytes>=0,"MSG_064");
                if (!bytes) break;
                if (zip) {
                    require(bytes<=remaining,"MSG_089");
                    remaining-=bytes;
                }
                require(output.write(block.constData(),bytes)==bytes,"MSG_065");
                if (progress && imageSize>0) {
                    const auto pos=archive_filter_bytes(reader.get(),0);
                    const int percent=qBound(0,int(100.0*pos/imageSize),100);
                    if (percent!=previous) progress(previous=percent);
                }
            }
            require(output.flush(),"MSG_065");
            output.close();
            if (preserveTime) setTime(destination,mtime);
        }
    }
    require(result==ARCHIVE_EOF,"MSG_064");
    materializeIsoAliases(root,aliases);
    for (auto it=directoryTimes.crbegin();it!=directoryTimes.crend();++it)
        setTime(it->first,it->second);
    if (progress) progress(100);
}
