// SPDX-License-Identifier: GPL-3.0-or-later
// Linux adaptation of ISO configuration fixes in src/iso.c and src/rufus.c.
// Included by media.h in namespace Media.
inline bool redHatInstaller(const QString &label,const QString &path)
{
    static const QRegularExpression pattern(
        "^(?:(?:AlmaLinux|CentOS.*|Circle.*|OL|RHEL|Rocky|MIRACLE-LINUX)-[89]|Fedora.*-3[3-9])");
    return !path.contains("netinst",Qt::CaseInsensitive) && pattern.match(label).hasMatch();
}

inline void patchBootLabels(const Plan &p,const QString &root,const QString &volume)
{
    const bool repo=redHatInstaller(p.isoLabel,p.input);
    if (p.isoLabel.isEmpty()) return;
    const bool fat=p.fs.startsWith("FAT");
    if (!repo && !fat && p.isoLabel==volume) return;
    static const QSet<QByteArray> commands={"options","append","linux","linuxefi","linux16","$linux","${linux}","search","for","kernel"};
    const auto oldName=p.isoLabel.toUtf8().replace(" ","\\x20");
    const auto newName=volume.toUtf8().replace(" ","\\x20");
    QDirIterator it(root,{"*.cfg","*.conf"},QDir::Files|QDir::Hidden,QDirIterator::Subdirectories);
    while (it.hasNext()) {
        require(!cancelled,"MSG_211");
        QFile file(it.next());
        if (file.size()>4*MiB) continue;
        require(file.open(QIODevice::ReadOnly),"MSG_064");
        const auto original=file.readAll();
        require(file.error()==QFileDevice::NoError,"MSG_064");
        file.close();
        if (original.contains('\0')) continue;
        auto lines=original.split('\n');
        for (auto &line : lines) {
            auto token=line.simplified().split(' ').value(0).toLower();
            // FreeNAS GRUB refers to the source filesystem as well as its label.
            if (token=="set" && fat) {
                line.replace("cd9660:/dev/iso9660/"+p.isoLabel.toUtf8(),
                    "msdosfs:/dev/msdosfs/"+volume.toUtf8());
                continue;
            }
            if (!commands.contains(token)) continue;
            // A GRUB search can quote a literal label containing spaces.
            // Keep quotes intact and avoid changing an unrelated path component.
            const auto oldLiteral=p.isoLabel.toUtf8();
            if (oldLiteral!=oldName) {
                for (char quote : {'\'','"'})
                    line.replace(quote+oldLiteral+quote,quote+volume.toUtf8()+quote);
            }
            if (oldName!=newName) {
                auto delimiter=[](char c) { return QByteArray(" \t\r=:/\"'(),;").contains(c); };
                for (qsizetype pos=0;(pos=line.indexOf(oldName,pos))>=0;) {
                    const auto end=pos+oldName.size();
                    if (pos>0 && delimiter(line[pos-1]) && (end==line.size() || delimiter(line[end]))) {
                        line.replace(pos,oldName.size(),newName);
                        pos+=newName.size();
                    } else pos=end;
                }
            }
            if (repo) line.replace("inst.stage2=","inst.repo=");
        }
        const auto data=lines.join('\n');
        if (data==original) continue;
        QSaveFile out(file.fileName());
        require(out.open(QIODevice::WriteOnly) && out.write(data)==data.size() && out.commit(),"MSG_065");
    }
}

struct IsoAlias { QString target, text; };
using IsoAliases=QMap<QString,IsoAlias>;

inline QString isoAliasTarget(const QString &name,const QString &link,bool hard=false)
{
    if (link.isEmpty() || link.contains('\\')) return {};
    // Keep ".." until earlier directory links have been expanded.
    if (link.startsWith("//")) return {};
    if (link.startsWith('/')) return link.size()==1?QStringLiteral("."):link.mid(1);
    return hard?link:QFileInfo(name).path()+"/"+link;
}

// Materialize Rock Ridge aliases on FAT and NTFS without creating symlinks.
// The map stays authoritative even after an alias has been copied.
inline void materializeIsoAliases(const QString &root,const IsoAliases &aliases)
{
    if (aliases.isEmpty()) return;
    const auto canonical=QFileInfo(root).canonicalFilePath();
    require(!canonical.isEmpty(),"MSG_073");
    QMultiHash<QString,QString> children;
    for (auto it=aliases.cbegin();it!=aliases.cend();++it)
        children.insert(QFileInfo(it.key()).path(),QFileInfo(it.key()).fileName());

    auto resolve=[&](QString path) -> QString {
        QStringList pending=path.split('/',Qt::SkipEmptyParts), resolved;
        int followed=0;
        while (!pending.isEmpty()) {
            require(!cancelled,"MSG_211");
            const auto part=pending.takeFirst();
            if (part==".") continue;
            if (part=="..") {
                if (resolved.isEmpty()) return {};
                resolved.removeLast();
                continue;
            }
            if (resolved.size()>=256) return {};
            resolved.append(part);
            const auto alias=aliases.constFind(resolved.join('/'));
            if (alias==aliases.cend()) continue;
            if (alias->target.isEmpty() || ++followed>40) return {};
            // Each target already contains its parent relative to the ISO root.
            pending=alias->target.split('/',Qt::SkipEmptyParts)+pending;
            resolved.clear();
        }
        return resolved.isEmpty()?QStringLiteral("."):resolved.join('/');
    };

    QByteArray block(256*1024,Qt::Uninitialized);
    QSet<QString> parents;
    std::function<void(const QString &,const QString &)> copy;
    copy=[&](const QString &name,const QString &destination) {
        require(!cancelled,"MSG_211");
        const auto resolved=resolve(name);
        const auto alias=aliases.constFind(name);
        const QFileInfo source(canonical+"/"+resolved);
        if (resolved.isEmpty() || !source.exists() || parents.contains(resolved)) {
            require(alias!=aliases.cend() && !alias->text.isEmpty(),"MSG_073");
            save(destination,alias->text.toUtf8());
            return;
        }
        const auto path=source.canonicalFilePath();
        require(path==canonical || path.startsWith(canonical+"/"),"MSG_073");
        if (source.isDir()) {
            require(parents.size()<256 && QDir().mkdir(destination),"MSG_065");
            parents.insert(resolved);
            const auto entries=QDir(path).entryList(QDir::AllEntries|QDir::Hidden|QDir::System|QDir::NoDotAndDotDot);
            QSet<QString> names(entries.cbegin(),entries.cend());
            for (const auto &child : children.values(resolved)) names.insert(child);
            for (const auto &child : names)
                copy(resolved=="."?child:resolved+"/"+child,destination+"/"+child);
            parents.remove(resolved);
            return;
        }
        require(source.isFile(),"MSG_073");
        QFile input(path), output(destination);
        require(input.open(QIODevice::ReadOnly) && output.open(QIODevice::WriteOnly|QIODevice::NewOnly),"MSG_065");
        while (!input.atEnd()) {
            require(!cancelled,"MSG_211");
            const auto bytes=input.read(block.data(),block.size());
            require(bytes>0 && output.write(block.constData(),bytes)==bytes,"MSG_065");
        }
        require(output.flush(),"MSG_065");
    };

    const QDir dir(canonical);
    for (auto it=aliases.cbegin();it!=aliases.cend();++it) {
        const auto destination=dir.filePath(it.key());
        require(!QFileInfo::exists(destination),"MSG_073");
        parents={"."};
        for (auto parent=QFileInfo(it.key()).path();parent!=".";parent=QFileInfo(parent).path())
            parents.insert(parent);
        copy(it.key(),destination);
    }
}

inline void normalizeIsoTree(const QString &root)
{
    const QString prefix=QFileInfo(root).canonicalFilePath()+"/";
    require(prefix!="/","MSG_073");
    const auto filters=QDir::AllEntries|QDir::Hidden|QDir::System|QDir::NoDotAndDotDot;
    IsoAliases aliases;
    const QDir dir(root);
    {
        QDirIterator it(root,filters,QDirIterator::Subdirectories);
        while (it.hasNext()) {
            require(!cancelled,"MSG_211");
            const auto path=it.next();
            if (!it.fileInfo().isSymLink()) {
                require(it.fileInfo().isDir() || it.fileInfo().isFile(),"MSG_073");
                continue;
            }
            QByteArray link(4096,Qt::Uninitialized);
            const auto bytes=readlink(QFile::encodeName(path).constData(),link.data(),link.size());
            require(bytes>0 && bytes<link.size(),"MSG_073");
            const auto text=QFile::decodeName(link.left(bytes)), name=dir.relativeFilePath(path);
            aliases.insert(name,{isoAliasTarget(name,text),text});
        }
    }
    for (auto it=aliases.cbegin();it!=aliases.cend();++it)
        require(QFile::remove(dir.filePath(it.key())),"MSG_074");
    materializeIsoAliases(root,aliases);
    QStringList paths;
    static const QRegularExpression invalid("[*?<>:|\"]");
    QDirIterator it(root,filters,QDirIterator::Subdirectories);
    while (it.hasNext()) {
        require(!cancelled,"MSG_211");
        const auto path=it.next();
        if (it.fileInfo().fileName().contains(invalid)) paths.append(path);
    }
    // Rename descendants before directories, and never overwrite a collision.
    std::sort(paths.begin(),paths.end(),std::greater<QString>());
    for (const auto &path : paths) {
        auto info=QFileInfo(path);
        QString clean=info.fileName().replace(invalid,"_");
        require(info.dir().rename(info.fileName(),clean),"MSG_074");
    }
}
