// SPDX-License-Identifier: GPL-3.0-or-later
// A new file in the destination directory, never a block device.
inline void createVirtualDisk(Plan plan,const QString &target)
{
    const QFileInfo dest(target);
    require(!dest.exists() && !dest.isSymLink() && plan.mode==Format && plan.gpt &&
            plan.sector==512 && !plan.superFloppy,"MSG_065");
    QTemporaryDir temp(dest.absolutePath()+"/.fuscus-XXXXXX");
    require(temp.isValid(),"MSG_065");
    build(plan,temp.path());
    auto image=temp.filePath("disk.img");
    const auto suffix=dest.suffix().toLower();
    if (suffix!="img") {
        require(suffix=="vhd" || suffix=="vhdx","MSG_052");
        const QString fmt=suffix=="vhd"?"vpc":"vhdx";
        const auto out=temp.filePath("export");
        QStringList args={"convert","-f","raw","-O",fmt};
        if (fmt=="vpc") args<<"-o"<<"force_size=on";
        run("qemu-img",args<<image<<out);
        run("qemu-img",{"compare","-f","raw","-F",fmt,image,out});
        image=out;
    }
    require(!cancelled,"MSG_211");
    require(QFile::rename(image,target),"MSG_065");
}
