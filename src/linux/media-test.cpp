// SPDX-License-Identifier: GPL-3.0-or-later
#include "media.h"
#include "udf-test.h"
static void checkFormats()
{
    using namespace Media;
    QTemporaryDir dir;
    require(dir.isValid(),"temporary directory");
    checkUdfMetadata(dir.path());
    {
        Plan disk;
        disk.mode=Format;
        disk.size=256*MiB;
        disk.autorun=false;
        disk.largeFat=true;
        disk.cluster=2048;
        const auto path=dir.filePath("virtual.img");
        createVirtualDisk(disk,path);
        QFile img(path);
        require(img.open(QIODevice::ReadOnly) && img.size()==disk.size && img.seek(512) &&
            img.read(8)=="EFI PART" && img.seek(MiB+82) && img.read(8)=="FAT32   ","virtual GPT");
        bool rejected=false;
        try { createVirtualDisk(disk,path); } catch (const QString &) { rejected=true; }
        require(rejected,"virtual image overwrite");
        disk.cluster=4096;
        require(refsScript(disk,"nonce").contains("format fs=refs quick unit=4096"),"ReFS command");
        disk.label="X & echo";
        rejected=false;
        try { refsScript(disk,"nonce"); } catch (const QString &) { rejected=true; }
        require(rejected,"unsafe ReFS label");
    }
    Plan p;
    require(p.directTools().isEmpty(),"DD does not need formatters");
    {
        Plan live;
        live.mode=Persistent;
        require(live.directTools()==QStringList{"/usr/sbin/sfdisk","/usr/sbin/mkfs.ext4"},
            "hybrid persistence tools");
        live.sector=4096;
        live.fs="NTFS";
        require(live.directTools().contains("/usr/sbin/mkfs.fat") &&
            live.directTools().contains("/usr/sbin/mkfs.ntfs"),"4Kn data and ESP formatters");
    }
    p.isoLabel="Rocky-9";
    auto cfg=dir.filePath("grub.cfg");
    save(cfg,"linux /kernel inst.stage2=hd:LABEL=Rocky-9\n# Rocky-9\n");
    patchBootLabels(p,dir.path(),"USB");
    QFile config(cfg);
    require(config.open(QIODevice::ReadOnly) &&
        config.readAll()=="linux /kernel inst.repo=hd:LABEL=USB\n# Rocky-9\n","ISO labels");
    config.close();
    const auto quoted=dir.filePath("vendor.conf");
    p.isoLabel="LIVE ISO";
    save(quoted,"search --label 'LIVE ISO'\nlinux16 /v root=LABEL=LIVE\\x20ISO\n");
    patchBootLabels(p,dir.path(),"NEW USB");
    QFile vendor(quoted);
    require(vendor.open(QIODevice::ReadOnly) &&
        vendor.readAll()=="search --label 'NEW USB'\nlinux16 /v root=LABEL=NEW\\x20USB\n","GRUB label quoting");
    const auto fragmented=dir.filePath("fragmented");
    save(fragmented,"abcd....ef....ghijkl");
    QByteArray read;
    require(isoRead(fragmented,{{0,4},{8,2},{14,6}},2,7,read) && read=="cdefghi",
        "ISO read across three non-contiguous extents");
    // Hidden El Torito no-emulation entry. The load count is one sector
    // but the FAT volume size comes from its BPB.
    QByteArray disc(80*2048,0);
    const int bootRecord=17*2048, catalog=24*2048, fatStart=40*2048;
    disc.replace(bootRecord+1,5,"CD001");
    disc.replace(bootRecord+7,23,"EL TORITO SPECIFICATION");
    qToLittleEndian<quint32>(24,disc.data()+bootRecord+71);
    disc[catalog]=1;
    disc[catalog+1]=char(0xef);
    qToLittleEndian<quint16>(0xaa55,disc.data()+catalog+30);
    qToLittleEndian<quint16>(quint16(0-0xef01-0xaa55),disc.data()+catalog+28);
    disc[catalog+32]=char(0x88);
    disc[catalog+38]=1;
    qToLittleEndian<quint32>(40,disc.data()+catalog+40);
    qToLittleEndian<quint16>(512,disc.data()+fatStart+11);
    disc[fatStart+13]=1;
    qToLittleEndian<quint16>(128,disc.data()+fatStart+19);
    qToLittleEndian<quint16>(0xaa55,disc.data()+fatStart+510);
    const auto hidden=dir.filePath("hidden.iso");
    save(hidden,disc);
    const auto volumes=elToritoFatVolumes(hidden);
    require(volumes.size()==1 && volumes.first().first==fatStart &&
        volumes.first().second==65536,"El Torito BPB length");
    disc[catalog+33]=4;
    disc.replace(fatStart+512,512,disc.mid(fatStart,512));
    disc[fatStart+450]=char(0xef);
    qToLittleEndian<quint32>(1,disc.data()+fatStart+454);
    qToLittleEndian<quint32>(128,disc.data()+fatStart+458);
    const auto hardDisk=dir.filePath("eltorito-hdd.iso");
    save(hardDisk,disc);
    const auto hddVolumes=elToritoFatVolumes(hardDisk);
    require(hddVolumes.size()==1 && hddVolumes.first().first==fatStart+512 &&
        hddVolumes.first().second==65536,"El Torito HDD ESP");
    qToLittleEndian<quint32>(127,disc.data()+fatStart+458);
    const auto truncatedHdd=dir.filePath("eltorito-truncated.iso");
    save(truncatedHdd,disc);
    require(elToritoFatVolumes(truncatedHdd).isEmpty(),"El Torito BPB exceeds ESP");
    disc[catalog+33]=0;
    disc[catalog+28]=0;
    const auto damaged=dir.filePath("invalid-catalog.iso");
    save(damaged,disc);
    require(elToritoFatVolumes(damaged).isEmpty(),"El Torito catalog checksum");
    QFile db("res/dbx/dbx_x64.efiauth2");
    require(db.open(QIODevice::ReadOnly) && !Revocation::dbxHashes(db.readAll(),true).isEmpty(),"DBX");
    require(!Revocation::revokedSbat("grub,1,vendor","grub,2").isEmpty() &&
        Revocation::revokedSbat("grub,2,vendor","grub,2").isEmpty(),"SBAT");
    QByteArray footer(512,0),segment(24,0),block(512,'X');
    footer.replace(0,6,"VENTOY");
    footer[8]=1;
    segment[0]=segment[8]=1;
    p.size=1536;
    qToLittleEndian<quint64>(p.size,footer.data()+12);
    footer[28]=1;
    qToLittleEndian(vtsiChecksum(segment),footer.data()+32);
    qToLittleEndian<quint64>(512,footer.data()+36);
    qToLittleEndian(vtsiChecksum(footer),footer.data()+24);
    p.input=dir.filePath("sample.vtsi");
    save(p.input,block+segment+footer);
    QFile disk(dir.filePath("result.img"));
    expandImage(p,disk.fileName());
    require(disk.open(QIODevice::ReadOnly) &&
        disk.readAll()==QByteArray(512,0)+block+QByteArray(512,0),"VTSI");
    auto source=dir.filePath("raw.img");
    save(source,block);
    for (QString ext : {"zip","lzma","Z"}) {
        p.input=source+"."+ext;
        if (ext=="zip") run("7z",{"a","-tzip",p.input,source});
        if (ext=="lzma") run("xz",{"--format=lzma","-c",source},{},p.input);
        // Unix compress, 9-bit codes for A and B.
        if (ext=="Z") save(p.input,QByteArray::fromHex("1f9d90418400"));
        QFile result(dir.filePath("out-"+ext));
        expandImage(p,result.fileName());
        require(result.open(QIODevice::ReadOnly) &&
            result.readAll()==(ext=="Z"?QByteArray("AB"):block),ext);
    }
    run("7z",{"a","-tzip",source+".zip",cfg});
    p.input=source+".zip";
    bool rejected=false;
    try { expandImage(p,dir.filePath("multi.img")); }
    catch (const QString &err) { rejected=err=="MSG_081"; }
    require(rejected,"multi-image ZIP");
    footer[511]=1;
    p.input=dir.filePath("corrupt.vtsi");
    save(p.input,block+segment+footer);
    try { expandImage(p,dir.filePath("bad.img")); }
    catch (const QString &) { return; }
    throw QString("VTSI checksum");
}

static void checkFfu()
{
    using namespace Media;
    QTemporaryDir dir;
    require(dir.isValid(),"FFU temporary directory");
    const auto capture=ffuCaptureScript("example",2);
    require(capture.contains("/Capture-FFU") && capture.contains("/Optimize-FFU") &&
        capture.contains("/PartitionNumber:2") && capture.contains("FAILED-example") &&
        !ffuCaptureScript("example",0).contains("/PartitionNumber"),"FFU optimization script");
    const auto script=ffuApplyScript("example");
    require(script.contains("/Apply-FFU") && script.contains("PhysicalDrive0") &&
        script.contains(">COM1 echo FUSCUS-example") && !script.contains("diskpart"),"FFU WinPE script");
    const auto gptRaw=dir.filePath("gpt.raw"), gptFfu=dir.filePath("gpt.ffu");
    const auto larger=dir.filePath("gpt-larger.raw");
    create(gptRaw,4*MiB);
    run("/usr/sbin/sfdisk",{"--no-reread","--no-tell-kernel",gptRaw},
        "label: gpt\nstart=2048,size=2048,type=linux\n");
    exportFfu(gptRaw,gptFfu,512);
    Plan largerPlan;
    largerPlan.input=gptFfu;
    largerPlan.size=8*MiB;
    largerPlan.allowUnsignedFfu=true;
    expandFfu(largerPlan,larger);
    QFile gpt(larger);
    require(gpt.open(QIODevice::ReadOnly) && gpt.size()==largerPlan.size &&
        gpt.seek(512),"relocated FFU GPT");
    const auto primary=gpt.read(512);
    require(primary.startsWith("EFI PART") && le64(primary,32)==quint64(largerPlan.size/512-1) &&
        gpt.seek(largerPlan.size-512) && gpt.read(8)=="EFI PART","relocated FFU GPT headers");
    QFile originalGpt(gptFfu);
    require(originalGpt.open(QIODevice::ReadOnly),"smaller GPT fixture");
    auto optimized=originalGpt.readAll();
    const auto block=1024*le32(optimized,16);
    const auto hashes=le32(optimized,28);
    const auto imageStart=(32+hashes+block-1)/block*block;
    const auto minCount=optimized.indexOf("MinSectorCount = 8192",imageStart);
    require(minCount>=0 && minCount<imageStart+block,"smaller GPT manifest");
    optimized.replace(minCount,21,"MinSectorCount = 6144");
    optimized.replace(32,32,QCryptographicHash::hash(optimized.mid(imageStart,block),QCryptographicHash::Sha256));
    Plan smallerPlan=largerPlan;
    smallerPlan.input=dir.filePath("optimized.ffu");
    smallerPlan.size=3*MiB;
    save(smallerPlan.input,optimized);
    const auto smaller=dir.filePath("gpt-smaller.raw");
    expandFfu(smallerPlan,smaller);
    QFile smallGpt(smaller);
    require(smallGpt.open(QIODevice::ReadOnly) && smallGpt.size()==smallerPlan.size &&
        smallGpt.seek(smallerPlan.size-512) && smallGpt.read(8)=="EFI PART",
        "smaller FFU GPT headers");
    for (unsigned sector : {512u,4096u}) {
        const auto path=dir.filePath(QString::number(sector));
        const auto unaligned=QByteArray(MiB,'P')+QByteArray(sector,'T');
        save(path+".raw",unaligned);
        exportFfu(path+".raw",path+".ffu",sector);
        Plan tailPlan;
        tailPlan.input=path+".ffu";
        tailPlan.allowUnsignedFfu=true;
        tailPlan.sector=sector;
        tailPlan.size=2*MiB;
        expandFfu(tailPlan,path+".restored");
        QFile restored(path+".restored");
        require(restored.open(QIODevice::ReadOnly) &&
            restored.readAll()==unaligned+QByteArray(tailPlan.size-unaligned.size(),0),
            "FFU sector-aligned tail");
    }
    {
        const auto path=dir.filePath("gpt-4kn");
        create(path+".raw",8*MiB+4096);
        run("/usr/sbin/sfdisk",{"--no-reread","--no-tell-kernel","--sector-size","4096",path+".raw"},
            "label: gpt\nstart=256,size=256,type=linux\n");
        exportFfu(path+".raw",path+".ffu",4096);
        Plan fourKPlan;
        fourKPlan.input=path+".ffu";
        fourKPlan.allowUnsignedFfu=true;
        fourKPlan.sector=4096;
        fourKPlan.size=16*MiB;
        expandFfu(fourKPlan,path+".restored");
        QFile restored(path+".restored");
        require(restored.open(QIODevice::ReadOnly) && restored.seek(4096),"4Kn FFU header");
        const auto header=restored.read(4096);
        require(header.startsWith("EFI PART") && le64(header,32)==quint64(fourKPlan.size/4096-1) &&
            restored.seek(fourKPlan.size-4096) && restored.read(8)=="EFI PART","4Kn FFU GPT relocation");
        require(!ffuGptIdentity(restored,4096).isEmpty(),"restored GPT copies");
        restored.close();
        require(restored.open(QIODevice::ReadWrite) && restored.seek(fourKPlan.size-4096+16),
            "backup GPT checksum");
        const auto checksum=restored.read(1);
        require(checksum.size()==1 && restored.seek(fourKPlan.size-4096+16) &&
            restored.putChar(char(checksum.at(0)^1)) && restored.flush(),"corrupt GPT checksum");
        bool rejected=false;
        try { ffuGptIdentity(restored,4096); } catch (const QString &) { rejected=true; }
        require(rejected,"invalid backup GPT accepted");
    }
    const auto bytes=QByteArray(MiB/2,'A')+QByteArray(MiB/2,'B');
    const auto raw=dir.filePath("raw");
    save(raw,bytes);
    Plan plan;
    plan.size=bytes.size();
    plan.allowUnsignedFfu=true;
    plan.input=dir.filePath("v1.ffu");
    exportFfu(raw,plan.input,512);
    auto restore=[&](const QString &name) {
        QFile decoded(dir.filePath(name));
        expandFfu(plan,decoded.fileName());
        require(decoded.open(QIODevice::ReadOnly) && decoded.readAll()==bytes,"FFU round trip");
    };
    require(inspectFfu(plan.input).stores==1 && inspectFfu(plan.input).unsignedCatalog,"FFU inspection");
    restore("v1");
    Plan wrongSector=plan;
    wrongSector.sector=4096;
    bool rejected=false;
    try { expandFfu(wrongSector,dir.filePath("wrong-sector")); }
    catch (const QString &error) { rejected=error=="MSG_052"; }
    require(rejected,"FFU manifest sector mismatch");
    QFile exported(plan.input);
    require(exported.open(QIODevice::ReadOnly),"FFU fixture");
    auto file=exported.readAll();
    const int chunk=le32(file,16)*1024, tableLength=le32(file,28), first=(32+tableLength+chunk-1)/chunk*chunk;
    const int store=first+chunk;
    auto targeting=file;
    const auto manifestLength=le32(file,first+16);
    const auto manifest=file.mid(first+24,manifestLength);
    auto image=file.mid(first,24);
    qToLittleEndian<quint32>(28,image.data());
    image+=QByteArray::fromHex("01000000");
    image+=manifest;
    QByteArray targetingSizes(28,0);
    qToLittleEndian<quint32>(3,targetingSizes.data());
    image+=targetingSizes;
    image+=QByteArray::fromHex("4fc3894d"); // OÉM: three UTF-16 units, four UTF-8 bytes.
    targeting.replace(first,chunk,image.leftJustified(chunk,char(0)));
    targeting.replace(32,32,QCryptographicHash::hash(targeting.mid(first,chunk),QCryptographicHash::Sha256));
    plan.input=dir.filePath("targeting.ffu");
    save(plan.input,targeting);
    require(inspectFfu(plan.input).stores==1,"FFU targeting inspection");
    restore("targeting");
    auto descriptors=file.mid(store+248,16);
    file.replace(store+262,16,descriptors);
    qToLittleEndian<quint16>(2,file.data()+store+4);
    qToLittleEndian<quint16>(1,file.data()+store+248);
    qToLittleEndian<quint16>(1,file.data()+store+250);
    qToLittleEndian<quint64>(bytes.size(),file.data()+store+252);
    qToLittleEndian<quint16>(0,file.data()+store+260);
    const auto hash=QCryptographicHash::hash(file.mid(store,chunk),QCryptographicHash::Sha256);
    file.replace(64,32,hash);
    plan.input=dir.filePath("v2.ffu");
    save(plan.input,file);
    restore("v2");
    // Store headers may follow the first descriptor directly or after padding.
    QByteArray second=file.mid(store,chunk);
    qToLittleEndian<quint16>(2,second.data()+248);
    qToLittleEndian<quint16>(2,second.data()+250);
    for (bool packed : {false,true}) {
        auto multi=file.left(store+chunk);
        qToLittleEndian<quint16>(2,multi.data()+store+248);
        if (packed) multi.replace(store+278,278,second.left(278));
        else multi+=second;
        multi+=bytes;
        multi+=bytes;
        const auto hashCount=(multi.size()-first)/chunk;
        require(32+hashCount*32<=first,"FFU fixture header space");
        qToLittleEndian<quint32>(hashCount*32,multi.data()+28);
        for (qsizetype i=0;i<hashCount;++i)
            multi.replace(32+32*i,32,QCryptographicHash::hash(multi.mid(first+i*chunk,chunk),QCryptographicHash::Sha256));
        plan.input=dir.filePath(packed?"packed.ffu":"aligned.ffu");
        save(plan.input,multi);
        require(inspectFfu(plan.input).stores==2,"FFU two stores");
        plan.ffuStore=1;
        restore(packed?"packed":"aligned");
        plan.ffuStore=0;
    }
    auto differentBlock=file;
    const int diskBlock=chunk/2, desc=store+262;
    qToLittleEndian<quint32>(diskBlock,differentBlock.data()+store+204);
    qToLittleEndian<quint32>(2,differentBlock.data()+store+208);
    qToLittleEndian<quint32>(32,differentBlock.data()+store+212);
    qToLittleEndian<quint32>(1,differentBlock.data()+desc+4);
    qToLittleEndian<quint32>(1,differentBlock.data()+desc+16);
    qToLittleEndian<quint32>(bytes.size()/diskBlock-1,differentBlock.data()+desc+20);
    qToLittleEndian<quint32>(1,differentBlock.data()+desc+28);
    differentBlock.replace(64,32,QCryptographicHash::hash(differentBlock.mid(store,chunk),QCryptographicHash::Sha256));
    plan.input=dir.filePath("different-block.ffu");
    save(plan.input,differentBlock);
    restore("different-block");
    auto partial=file;
    qToLittleEndian<quint32>(1,partial.data()+store);
    partial.replace(64,32,QCryptographicHash::hash(partial.mid(store,chunk),QCryptographicHash::Sha256));
    plan.input=dir.filePath("partial.ffu");
    save(plan.input,partial);
    const auto partialOutput=dir.filePath("partial.raw");
    bool partialRejected=false;
    try { expandFfu(plan,partialOutput); }
    catch (const QString &) { partialRejected=!QFileInfo::exists(partialOutput); }
    require(partialRejected,"FFU partial restore");
    const int payload=store+chunk;
    {
        // A single updated block and two preconditions. Everything else must
        // come from the original image, including bytes after the last write.
        auto delta=partial.left(payload+chunk);
        qToLittleEndian<quint32>(96,delta.data()+28);
        qToLittleEndian<quint64>(chunk,delta.data()+store+252);
        qToLittleEndian<quint32>(2,delta.data()+store+216);
        qToLittleEndian<quint32>(32,delta.data()+store+220);
        auto single=descriptors;
        qToLittleEndian<quint32>(1,single.data()+4);
        delta.replace(desc,48,QByteArray::fromHex(
            "01000000030000000400000058585858"
            "00070000020000000400000042424242")+single);
        delta.replace(64,32,QCryptographicHash::hash(delta.mid(store,chunk),QCryptographicHash::Sha256));
        Plan patch=plan;
        patch.input=dir.filePath("delta.ffu");
        patch.ffuBase=dir.filePath("base.img");
        save(patch.input,delta);
        const auto base=QByteArray(chunk,'X')+bytes.mid(chunk);
        save(patch.ffuBase,base);
        require(inspectFfu(patch.input).partialMask==1,"Partial FFU selection");
        QFile result(dir.filePath("patched.img")),original(patch.ffuBase);
        expandFfu(patch,result.fileName());
        require(result.open(QIODevice::ReadOnly) && result.readAll()==bytes &&
            original.open(QIODevice::ReadOnly) && original.readAll()==base,"Partial FFU snapshot");
        patch.ffuBase=dir.filePath("incorrect.img");
        auto wrong=base;
        wrong[0x700*512+2]='!';
        save(patch.ffuBase,wrong);
        bool mismatch=false;
        try { expandFfu(patch,dir.filePath("mismatch.img")); }
        catch (const QString &e) { mismatch=e.contains("base mismatch"); }
        require(mismatch,"Partial FFU must validate every range");
    }
    QByteArray packed;
    QByteArray compressedStore(chunk,0);
    compressedStore.replace(0,248,file.mid(store,248));
    qToLittleEndian<quint16>(1,compressedStore.data()+4);
    qToLittleEndian<quint16>(3,compressedStore.data()+8);
    qToLittleEndian<quint32>(bytes.size()/chunk,compressedStore.data()+208);
    qToLittleEndian<quint32>(20*(bytes.size()/chunk),compressedStore.data()+212);
    qToLittleEndian<quint32>(2,compressedStore.data()+248);
    for (int block=0;block<bytes.size()/chunk;++block) {
        QByteArray encoded;
        for (int pos=0;pos<chunk;pos+=4096) {
            encoded+=QByteArray::fromHex("ff3f"); // LZNT1 literal chunk of 4096 bytes.
            encoded+=bytes.mid(block*chunk+pos,4096);
        }
        auto *descriptor=compressedStore.data()+252+20*block;
        qToLittleEndian<quint32>(1,descriptor);
        qToLittleEndian<quint32>(1,descriptor+4);
        qToLittleEndian<quint32>(encoded.size(),descriptor+8);
        qToLittleEndian<quint32>(block,descriptor+16);
        packed+=encoded;
    }
    auto compressed=file.left(payload);
    compressed.replace(store,chunk,compressedStore);
    compressed.replace(64,32,QCryptographicHash::hash(compressedStore,QCryptographicHash::Sha256));
    compressed+=packed;
    plan.input=dir.filePath("compressed.ffu");
    save(plan.input,compressed);
    restore("lznt1");
    // Two LZNT1 records contribute to each single SHA-256 chunk.
    auto smallRecords=compressedStore;
    qToLittleEndian<quint32>(diskBlock,smallRecords.data()+204);
    qToLittleEndian<quint32>(bytes.size()/diskBlock,smallRecords.data()+208);
    qToLittleEndian<quint32>(20*(bytes.size()/diskBlock),smallRecords.data()+212);
    for (int block=0;block<bytes.size()/diskBlock;++block) {
        auto *record=smallRecords.data()+252+20*block;
        qToLittleEndian<quint32>(1,record);
        qToLittleEndian<quint32>(1,record+4);
        qToLittleEndian<quint32>(diskBlock+2*(diskBlock/4096),record+8);
        qToLittleEndian<quint32>(0,record+12);
        qToLittleEndian<quint32>(block,record+16);
    }
    compressed.replace(store,chunk,smallRecords);
    compressed.replace(64,32,QCryptographicHash::hash(smallRecords,QCryptographicHash::Sha256));
    plan.input=dir.filePath("compressed-small.ffu");
    save(plan.input,compressed);
    restore("lznt1-small");
    file[file.size()-1]='!';
    plan.input=dir.filePath("damaged.ffu");
    save(plan.input,file);
    try { expandFfu(plan,dir.filePath("invalid")); }
    catch (const QString &) { return; }
    throw QString("FFU corrupt payload accepted");
}

static void checkAnswers()
{
    using namespace Media;
    require(windowsTimeZone("Asia/Tbilisi")=="Georgian Standard Time","Tbilisi");
    require(windowsTimeZone("Europe/Lisbon")=="GMT Standard Time","Lisbon");
    require(windowsTimeZone("Australia/Sydney")=="AUS Eastern Standard Time","Sydney");
    for (int flags=0; flags<4096; ++flags) {
        Plan p;
        p.requirements=flags&1;
        p.silent=flags&2;
        p.regional=flags&4;
        p.privacy=flags&8;
        p.offline=flags&16;
        p.noEncryption=flags&32;
        p.qol=flags&64;
        p.skuSiPolicy=flags&128;
        p.sMode=flags&256;
        p.offlineDrives=flags&512;
        p.ms2023=flags&1024;
        if (flags&2048) p.username="Tester&<";
        p.edition=4;
        p.uiLanguage="ru-RU";
        auto xml=answer(p);
        QXmlStreamReader reader(xml);
        QStringList passes;
        while (!reader.atEnd()) {
            reader.readNext();
            if (reader.isStartElement() && reader.name()==u"settings")
                passes<<reader.attributes().value("pass").toString();
        }
        require(!reader.hasError() && passes.contains("windowsPE")==p.winPePass() &&
            passes.contains("offlineServicing")==bool(p.sMode || p.offlineDrives) &&
            xml.contains("<WillWipeDisk>true</WillWipeDisk>")==p.silent &&
            xml.contains("<Value>4</Value>")==p.silent &&
            (!p.silent || xml.contains("<UILanguage>ru-RU</UILanguage>")) &&
            xml.contains("<LocalAccount ")==!p.username.isEmpty(),
            QString("Unattend %1: %2").arg(flags).arg(reader.errorString()));
    }
    qInfo()<<"4096 XML combinations OK";
}

static void checkImages()
{
    using namespace Media;
    {
        QTemporaryDir tmp;
        require(tmp.isValid() && QDir(tmp.path()).mkdir("pool"),"ISO alias fixture");
        save(tmp.filePath("pool/data"),"payload");
        require(QDir(tmp.path()).mkpath("EFI/Boot"),"EFI fixture");
        save(tmp.filePath("EFI/Boot/bootx64.efi"),"../missing");
        save(tmp.filePath("EFI/Boot/grub.cfg"),"keep");
        mergeEfiFat(tmp.path(),{{"efi/boot/bootx64.efi","replacement"},
            {"efi/boot/grub.cfg","skip"},{"efi/boot/grubx64.efi","grub"}});
        QFile boot(tmp.filePath("EFI/Boot/bootx64.efi")),cfg(tmp.filePath("EFI/Boot/grub.cfg"));
        require(boot.open(QIODevice::ReadOnly) && boot.readAll()=="replacement" &&
            cfg.open(QIODevice::ReadOnly) && cfg.readAll()=="keep" &&
            QFileInfo::exists(tmp.filePath("EFI/Boot/grubx64.efi")),"EFI FAT merge");
        require(QDir(tmp.path()).mkdir("pool/nested"),"nested directory");
        const IsoAliases aliases={
            {"deep",{"pool/nested","/pool/nested"}},
            {"via-parent",{isoAliasTarget("via-parent","deep/../data"),"deep/../data"}},
            {"copy",{"pool","pool"}},
            {"pool/self",{"pool","."}},
            {"file",{"copy/data","copy/data"}},
            {"external",{"","../elsewhere"}}
        };
        materializeIsoAliases(tmp.path(),aliases);
        for (const QString &name : {"copy/data","file","via-parent","copy/self","pool/self","external"}) {
            QFile file(tmp.filePath(name));
            const QByteArray expected=name=="external"?"../elsewhere":name.endsWith("/self")?".":"payload";
            require(!QFileInfo(file).isSymLink() && file.open(QIODevice::ReadOnly) &&
                file.readAll()==expected,"ISO directory alias "+name);
        }
    }
    for (QString arch : {"ia32","x64","aa64","arm","loongarch64","riscv64"})
        require(efiArchitecture("res/md5/boot"+arch+".efi")==arch,"EFI "+arch);
    require(efiArchitecture("res/icons/rufus.ico").isEmpty(),"invalid EFI");
    QList<WimImage> images;
    parseWimXml(R"(<WIM><IMAGE INDEX="6"><WINDOWS><LANGUAGES><LANGUAGE>en-US</LANGUAGE>
        <LANGUAGE>de-DE</LANGUAGE><DEFAULT>fr-FR</DEFAULT></LANGUAGES></WINDOWS></IMAGE></WIM>)",images);
    require(images.size()==1 && images.first().language=="fr-FR" && images.first().index==6,"WIM locale");
    QTemporaryDir dir;
    auto source=dir.filePath("input"), target=dir.filePath("output"), parts=dir.filePath("sources");
    require(dir.isValid() && QDir().mkpath(source) && QDir().mkpath(parts),"SWM paths");
    for (int i=0;i<3;i++) save(source+"/"+QString::number(i),QByteArray(800000,char('a'+i)));
    auto file=dir.filePath("image.wim");
    run("wimlib-imagex",{"capture",source,file,"Test","--compress=none"});
    run("wimlib-imagex",{"split",file,parts+"/install.swm","1"});
    require(QFileInfo::exists(parts+"/install2.swm"),"SWM parts");
    run("wimlib-imagex",applyWindowsImage(installationImage(dir.path()),1,target));
    for (int i=0;i<3;i++)
        require(md5File(source+"/"+QString::number(i))==md5File(target+"/"+QString::number(i)),"SWM data");
    qInfo()<<"EFI architectures, WIM language and split WIM OK";
}

static void checkChoices()
{
    using namespace Media;
    require(grubFileSystems(QByteArrayLiteral("fshelp\0fat\0fshelp\0NTFS\0fshelp\0bad"))==
        QSet<QByteArray>{"fat","ntfs"},"GetGrubFs");
    QByteArray cfg=QByteArray(112,'#')+"\nlinuxefi /v boot=live\r\n"
        "APPEND boot=live quiet\nlinux /v boot=live persistence\n"
        "linux /v boot=live nopersistence\nlinux /v boot=live-other\n";
    auto patched=persistenceConfig(cfg);
    require(patched.size()==cfg.size() && patched.count("persistence live-media-offset=0")==2 &&
        patched.count("live-media-offset=0")==3 &&
        patched.contains("boot=live nopersistence") && patched.contains("boot=live-other") &&
        persistenceConfig(patched).isEmpty(),"Debian Live kernel arguments");
    require(persistenceConfig("linux /v boot=live").isEmpty(),"ISO extent overflow");
    require(persistenceConfig("linux /live/vmlinuz boot=live findiso=${iso_path}\n",false,false)==
        "linux /live/vmlinuz boot=live persistence\n" &&
        persistenceConfig("linux /live/vmlinuz boot=live persistence-read-only\n",false,false).isEmpty(),
        "Extracted Debian Live persistence");
    const QByteArray helper="root_persistence_label () {\n"
        "if [ ! -e \"/dev/disk/by-label/writable\" ] && [ -e \"/dev/disk/by-label/casper-rw\" ]; then\n"
        "root_persistence=casper-rw\nelse\nroot_persistence=writable\nfi\n}";
    require(casperDefault("$(root_persistence_label)",{},helper)=="writable" &&
        casperDefault("$(root_persistence_label)",{},helper.left(60)).isEmpty(),"Casper helper");
    require(casperDefault("root_persistence='casper-rw'\n","export root_persistence=writable # override")=="writable" &&
        casperDefault("root_persistence=casper-rw","root_persistence=$label").isEmpty() &&
        casperDefault("root_persistence=${root_persistence:-writable}","")=="writable" &&
        casperDefault("# root_persistence=writable","").isEmpty(),"Casper label selection");
    require(persistenceConfig("linux /casper/vmlinuz.efi quiet ---\n",true,false)==
        "linux /casper/vmlinuz.efi persistent quiet ---\n" &&
        persistenceConfig("linux /casper/vmlinuz boot=casper persistent-name=other",true,false).isEmpty() &&
        persistenceConfig("linux /casper/vmlinuz nopersistent",true,false).isEmpty(),"Extracted Casper");
    auto ubuntu=persistenceConfig(QByteArray(80,'#')+"\nlinux /casper/vmlinuz file=/cdrom/preseed/ubuntu.seed maybe-ubiquity ---\n"
        "append boot=casper quiet\nlinux /casper/vmlinuz ---\nkernel /casper/vmlinuz\n",true);
    require(ubuntu.contains("persistent file=/cdrom/preseed") && !ubuntu.contains("maybe-ubiquity") &&
        ubuntu.contains("boot=casper persistent") && ubuntu.count("/casper/vmlinuz persistent")==3 &&
        persistenceConfig(ubuntu,true).isEmpty(),"Casper kernel arguments");
    Plan portablePlan;
    require(!portableScript(portablePlan).contains("SanPolicy") &&
        !portableScript(portablePlan).contains("/offline"),"legacy BCDBoot");
    portablePlan.offlineDrives=true;
    portablePlan.ms2023=true;
    portablePlan.build=26200;
    auto script=portableScript(portablePlan);
    require(script.contains("/offline /bootex") && script.contains("SanPolicy") &&
        script.contains("EFI_EX goto fail") && !script.contains("@SAN@"),"WinPE flags");
    portablePlan.gpt=false;
    portablePlan.portableToken="0123456789abcdef0123456789abcdef";
    const auto mbrScript=portableScript(portablePlan,true);
    require(!mbrScript.contains("findstr") && mbrScript.contains("if not defined VERIFIED goto hivefail") &&
        mbrScript.contains("ControlSet%CS:~-3%") && mbrScript.contains("echo convert mbr") && mbrScript.contains("echo active") &&
        mbrScript.contains("/f ALL") && mbrScript.contains("S:\\Boot\\BCD") &&
        mbrScript.contains(">S:\\FUSCUS.OK echo 0123456789abcdef0123456789abcdef"),
        "Windows To Go dual MBR script");
    portablePlan.portableBiosOnly=true;
    portablePlan.ms2023=false;
    const auto biosScript=portableScript(portablePlan,true);
    require(biosScript.contains("/f BIOS") && biosScript.contains("S:\\Boot\\BCD") &&
        !biosScript.contains("EFI\\Microsoft") && !biosScript.contains("/offline"),
        "Windows To Go BIOS-only script");
    portablePlan.portableBiosOnly=false;
    portablePlan.gpt=true;
    portablePlan.sector=4096;
    const auto native4kScript=portableScript(portablePlan,true);
    require(native4kScript.contains("create partition efi size=512 offset=1024") &&
        native4kScript.contains("/f UEFI"),"Windows To Go 4Kn GPT layout");
    const auto usb=7680*MiB;
    require(!clusterSizes("FAT16",usb,512).allowed,"FAT16 limit");
    require(clusterSizes("FAT32",usb,512).preferred==4096,"FAT32 default");
    require(clusterSizes("FAT32",64*1024*MiB,512).preferred==32768,"Large FAT32");
    require(clusterSizes("exFAT",usb,512).preferred==32768,"exFAT default");
    require(fileSystems(Windows,false,false,true)==QStringList{"NTFS"},"Windows BIOS");
    require(fileSystems(Portable,true,false,true)==QStringList{"NTFS"},"Windows To Go");
    require(fileSystems(UefiNtfs,true,false,true)==QStringList{"NTFS","exFAT"},"UEFI:NTFS");
    require(!fileSystems(Format,false,false,false).contains("ext4"),"advanced format");
    require(fileSystems(Raw,false,false,true).isEmpty(),"DD");
    for (QString fs : {"FAT16","FAT32","NTFS","exFAT"}) {
        QTemporaryDir tmp;
        Plan p;
        p.mode=Format;
        p.fs=fs;
        p.autorun=p.gpt=false;
        p.superFloppy=true;
        p.size=256*MiB;
        p.cluster=fs=="FAT16"?8192:fs=="FAT32"?2048:fs=="NTFS"?16384:65536;
        build(p,tmp.path());
        QFile disk(tmp.filePath("disk.img"));
        require(disk.open(QIODevice::ReadOnly),"SFD");
        auto sector=disk.read(512);
        require(sector.size()==512,"SFD sector");
        int bytes=fs=="exFAT"?1<<(quint8(sector[108])+quint8(sector[109])):
            le16(sector,11)*quint8(sector[13]);
        require(bytes==p.cluster,fs+" cluster size");
    }
    for (QString fs : {"FAT16","FAT32","NTFS","exFAT","ext4"}) {
        QTemporaryDir tmp;
        Plan p;
        p.mode=Format;
        p.fs=fs;
        p.sector=4096;
        p.size=512*MiB;
        p.gpt=fs!="FAT16" && fs!="NTFS";
        p.assets=QDir::currentPath()+"/res";
        p.autorun=fs.startsWith("FAT") || fs=="NTFS";
        auto choices=clusterSizes(fs,p.size,p.sector);
        require(choices.allowed && (fs=="ext4" || !(choices.allowed&4095)),"4Kn clusters");
        if (choices.allowed!=1) p.cluster=choices.preferred;
        build(p,tmp.path());
        QFile disk(tmp.filePath("disk.img"));
        require(disk.open(QIODevice::ReadOnly),"4Kn disk");
        run("/usr/sbin/sfdisk",{"--sector-size","4096","--verify",disk.fileName()});
        auto table=disk.read(12288);
        require(p.gpt ? table.mid(4096,8)=="EFI PART" && le64(table,8192+32)==256 :
            le32(table,454)==256,"4Kn first partition");
        require(disk.seek(Media::MiB),"4Kn offset");
        auto boot=disk.read(4096);
        if (fs=="ext4") require(le32(boot,1024+24)==2,"ext4 block size");
        else if (fs=="exFAT") require(boot[108]==12,"exFAT sector");
        else require(le16(boot,11)==4096 && le32(boot,28)==256,fs+" sector");
        qInfo()<<fs<<"4Kn OK";
    }
    for (int sector : {512,4096}) {
        QTemporaryDir tmp;
        Plan p;
        p.mode=Format;
        p.fs="UDF";
        p.sector=sector;
        p.gpt=true;
        p.size=256*MiB;
        build(p,tmp.path());
        QFile disk(tmp.filePath("disk.img"));
        require(disk.open(QIODevice::ReadOnly) && disk.seek(MiB+32768),"UDF volume");
        auto descriptors=disk.read(12288);
        require(descriptors.mid(1,5)=="BEA01" && descriptors.contains("NSR03") &&
            descriptors.contains("TEA01"),"UDF recognition");
        require(disk.seek(MiB+256*sector) && le16(disk.read(16),0)==2,"UDF anchor");
        qInfo()<<"UDF"<<sector<<"OK";
    }
    {
        QTemporaryDir tmp;
        Plan p;
        p.mode=UefiNtfs;
        p.fs="NTFS";
        p.size=512*MiB;
        p.sector=4096;
        p.autorun=false;
        p.assets=QDir::currentPath()+"/res";
        build(p,tmp.path());
        QFile f(tmp.filePath("disk.img"));
        require(f.open(QIODevice::ReadOnly) && f.seek(2*p.sector),"4Kn UEFI:NTFS GPT");
        const auto entries=f.read(256);
        require(entries.size()==256,"4Kn UEFI:NTFS entries");
        const auto start=le64(entries,128+32), end=le64(entries,128+40);
        require(end>=start && (end-start+1)*p.sector==quint64(uefiNtfsEspSize(p.sector)) &&
            f.seek(start*p.sector),"4Kn UEFI:NTFS offset");
        const auto bpb=f.read(512);
        require(bpb.size()==512 && le16(bpb,11)==p.sector && bpb.mid(82,5)=="FAT32",
            "4Kn UEFI:NTFS BPB");
    }
    for (Mode mode : {Syslinux4,Syslinux6,Grub2}) {
        QTemporaryDir tmp;
        Plan p;
        p.assets=QDir::currentPath()+"/res";
        p.mode=mode;
        p.input="/usr/lib/syslinux/modules/bios/ldlinux.c32";
        p.autorun=p.gpt=false;
        p.sector=p.cluster=4096;
        p.size=512*MiB;
        build(p,tmp.path());
        QFile disk(tmp.filePath("disk.img"));
        require(disk.open(QIODevice::ReadOnly),"4Kn BIOS disk");
        const auto mbr=disk.read(4096);
        require(mbr.size()==4096 && !memcmp(mbr.constData(),mbr4k,436) &&
            le16(mbr,510)==0xaa55 && quint8(mbr[446])==0x80 && le32(mbr,454)==256 &&
            disk.read(4096)==QByteArray(reinterpret_cast<const char *>(edd4k),4096),"4Kn BIOS MBR/SBR");
        if (mode==Grub2) {
            require(le16(mbr,436)>0 && disk.read(512)!=QByteArray(512,0),"4Kn GRUB core");
        } else {
            require(disk.seek(MiB),"4Kn PBR");
            const auto pbr=disk.read(4096);
            require(pbr.contains("SYSLINUX") && le16(pbr,11)==4096 && le32(pbr,28)==256 &&
                disk.seek(MiB+4096LL*le16(pbr,50)) && disk.read(4096)==pbr,"4Kn Syslinux BPB and backup");
        }
    }
    for (Mode mode : {FreeDos,ReactOS,Syslinux4,Grub2,UefiNtfs}) {
        QTemporaryDir tmp;
        Plan p;
        p.assets=QDir::currentPath()+"/res";
        p.mode=mode;
        p.autorun=p.gpt=false;
        p.size=256*MiB;
        p.fs=mode==UefiNtfs?"exFAT":"FAT16";
        build(p,tmp.path());
        QFile f(tmp.filePath("disk.img"));
        require(f.open(QIODevice::ReadOnly),"disk.img");
        auto mbr=f.read(512);
        require(mbr.size()==512 && le16(mbr,510)==0xaa55 && le32(mbr,454)==2048,"MBR");
        if (mode==UefiNtfs) {
            QFile loader(p.assets+"/uefi/uefi-ntfs.img");
            require(quint8(mbr[466])==0xef && loader.open(QIODevice::ReadOnly) &&
                f.seek(512LL*le32(mbr,470)) && f.read(MiB)==loader.readAll(),"UEFI:NTFS partition");
        } else {
            require(quint8(mbr[446])==0x80 && f.seek(MiB),"active MBR");
            auto sector=f.read(512);
            require(sector.mid(54,5)=="FAT16","FAT16 PBR");
            if (mode==Syslinux4) require(sector.contains("SYSLINUX"),"Syslinux PBR");
            if (mode==Grub2) require(f.seek(512) && f.read(512)!=QByteArray(512,0),"Grub SBR");
        }
    }
    qInfo()<<"Boot choices, SFD and cluster sizes OK";
}

int main(int argc,char **argv)
{
    QCoreApplication app(argc,argv);
    try { checkFfu(); checkFormats(); checkAnswers(); checkImages(); checkChoices(); }
    catch (const QString &error) { qCritical()<<error; return 4; }
    Media::Plan p;
    p.size=256*Media::MiB;
    p.assets=QDir::currentPath()+"/res";
    for (auto fs : {"FAT32","FAT16","NTFS","exFAT","ext2","ext3","ext4","FreeDOS","Windows","WindowsNT","WindowsMBR","WindowsDual","WindowsDualNT","persistence","casper-rw"}) {
        QTemporaryDir tmp;
        p.fs=fs;
        p.dualWindows=p.fs.startsWith("WindowsDual");
        p.oldBios=p.fs=="WindowsMBR";
        p.uefiValidation=p.fs=="Windows";
        p.autorun=p.fs!="WindowsNT";
        p.mode=Media::Format;
        p.requirements=p.silent=p.regional=false;
        p.gpt=p.fs!="FAT16";
        if (p.fs=="FreeDOS") { p.mode=Media::FreeDos; p.fs="FAT32"; p.gpt=false; }
        if (p.fs.startsWith("Windows")) {
            p.gpt=!p.dualWindows && !p.oldBios;
            p.mode=Media::Windows; p.fs=(p.fs=="Windows" || p.fs=="WindowsDual")?"FAT32":"NTFS"; p.requirements=p.fs=="FAT32";
            p.silent=!p.gpt;
            p.regional=true;
            p.input=tmp.filePath("test.iso");
            QDir().mkpath(tmp.filePath("test/EFI/Boot"));
            QDir().mkpath(tmp.filePath("test/sources"));
            Media::save(tmp.filePath("test/EFI/Boot/bootx64.efi"),"test");
            Media::save(tmp.filePath("test/sources/boot.wim"),"test");
            Media::save(tmp.filePath("test/bootmgr"),"test");
            if (p.uefiValidation)
                Media::save(tmp.filePath("test/md5sum.txt"),"00000000000000000000000000000000  ./obsolete");
            if (QStandardPaths::findExecutable("bsdtar").isEmpty())
                Media::run("genisoimage",{"-J","-R","-o",p.input,tmp.filePath("test")});
            else Media::run("bsdtar",{"--format=iso9660","-cf",p.input,"-C",tmp.filePath("test"),"."});
        }
        if (p.fs=="persistence" || p.fs=="casper-rw") {
            p.casper=p.fs=="casper-rw";
            p.mode=Media::Persistent; p.gpt=false;
            p.size=512*Media::MiB; p.persistence=256*Media::MiB;
            p.input=tmp.filePath("base.img");
            Media::create(p.input,64*Media::MiB);
            Media::run("/usr/sbin/sfdisk",{p.input},"label: dos\nstart=2048,type=83\n");
        }
        auto error=Media::prepare(p,tmp.path());
        qInfo()<<fs<<error;
        if (!error.isEmpty()) return 1;
        Media::run("/usr/sbin/sfdisk",{"--verify",tmp.filePath("disk.img")});
        if (p.mode==Media::Persistent) {
            QFile disk(tmp.filePath("disk.img"));
            if (!disk.open(QIODevice::ReadOnly) || !disk.seek(64*Media::MiB+1024)) return 13;
            const auto super=disk.read(256);
            if (super.size()!=256 || Media::le16(super,56)!=0xef53 ||
                super.mid(120,16).split('\0').first()!=p.fs.toLatin1() ||
                QFileInfo::exists(tmp.filePath("files/persistence.conf"))==p.casper) return 14;
        }
        if (p.mode==Media::Windows) {
            auto root=tmp.filePath("files");
            if (p.dualWindows) {
                QFile disk(tmp.filePath("disk.img"));
                Media::require(disk.open(QIODevice::ReadOnly),"dual MBR");
                auto mbr=disk.read(512);
                Media::require(mbr.size()==512 && quint8(mbr[446])==0x80 &&
                    (p.fs=="NTFS" ? quint8(mbr[466])==0xef :
                     disk.seek(Media::MiB) && disk.read(4096).contains("BOOTMGR")),"dual boot");
            }
            if (p.oldBios) {
                QFile disk(tmp.filePath("disk.img"));
                if (!disk.open(QIODevice::ReadOnly)) return 7;
                auto mbr=disk.read(512);
                if (mbr.size()!=512 || quint8(mbr[466])!=0xea ||
                    qFromLittleEndian<quint32>(mbr.constData()+454)!=126) return 8;
            }
            if (!p.autorun && !Media::find(root,"autorun.inf").isEmpty()) return 9;
            if (p.uefiValidation) {
                auto drive=tmp.filePath("disk.img")+"@@1048576";
                Media::run("mcopy",{"-i",drive,"::/efi/boot/bootx64.efi",tmp.filePath("loader")});
                if (Media::md5File(tmp.filePath("loader"))!=Media::md5File(p.assets+"/md5/bootx64.efi")) return 10;
                Media::run("mcopy",{"-i",drive,"::/md5sum.txt",tmp.filePath("checksums")});
                QFile sums(tmp.filePath("checksums"));
                if (!sums.open(QIODevice::ReadOnly)) return 11;
                const auto content=sums.readAll();
                if (!content.contains("098f6bcd4621d373cade4e832627b4f6  ./EFI/Boot/bootx64_original.efi") ||
                    content.contains("obsolete") || !content.contains("./autounattend.xml")) return 12;
            }
            auto top=Media::find(root,"autounattend.xml");
            auto panther=Media::find(root,"sources/$OEM$/$$/Panther/unattend.xml");
            if (top.isEmpty()==p.winPePass() || panther.isEmpty()!=p.winPePass()) return 5;
            QFile file(p.winPePass()?top:panther);
            if (!file.open(QIODevice::ReadOnly) || file.readAll()!=Media::answer(p)) return 6;
        }
        if (p.fs.startsWith("FAT")) {
            auto drive=tmp.filePath("disk.img")+"@@1048576";
            Media::run("mcopy",{"-i",drive,"::/autorun.inf",tmp.filePath("info")});
            QFile info(tmp.filePath("info"));
            if (!info.open(QIODevice::ReadOnly)) return 2;
            QTextStream text(&info);
            const auto autorun=text.readAll();
            if (!autorun.contains("https://b1ack.net") || !autorun.contains("icon=rufus.ico")) return 3;
            Media::run("mdir",{"-i",drive,"::/rufus.ico"});
            if (p.mode==Media::Windows)
                Media::run("mdir",{"-i",drive,"::/autounattend.xml"});
            if (p.mode==Media::FreeDos)
                Media::run("mdir",{"-i",drive,"::/KERNEL.SYS"});
        }
    }
}
