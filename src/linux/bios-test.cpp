// SPDX-License-Identifier: GPL-3.0-or-later
// File-only inputs for bios-test.sh.
#include "media.h"

int main(int argc,char **argv)
{
    QCoreApplication app(argc,argv);
    if (argc!=2) return 2;
    for (unsigned sector : {512u,4096u}) {
        for (auto mode : {Media::Grub2,Media::Syslinux4,Media::Syslinux6}) {
            Media::Plan p;
            p.mode=mode;
            p.fs="FAT32";
            p.sector=sector;
            p.size=512*Media::MiB;
            p.cluster=4096;
            p.gpt=p.autorun=false;
            p.assets=QDir::currentPath()+"/res";
            p.input="/usr/lib/syslinux/modules/bios/ldlinux.c32";
            const QString name=mode==Media::Grub2?"grub":mode==Media::Syslinux4?"sl4":"sl6";
            const auto dir=QDir(argv[1]).filePath(name+"-"+QString::number(sector));
            if (!QDir().mkdir(dir)) return 3;
            try { Media::build(p,dir); }
            catch (const QString &error) { qCritical()<<dir<<error; return 4; }
        }
    }
}
