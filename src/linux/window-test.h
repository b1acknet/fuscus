// SPDX-License-Identifier: GPL-3.0-or-later
// Exercise real Qt signals without starting the writer or selecting a real device.
inline bool checkWindowChoices(Window &w)
{
    using namespace Media;
    w.refreshTimer.stop();
    if (!w.advDriveOpen) w.advDriveToggle->click();
    if (!w.advFormatOpen) w.advFormatToggle->click();
    const auto full=w.size();
    w.advDriveToggle->click();
    const auto single=w.size();
    w.advFormatToggle->click();
    if (w.width()!=full.width() || single.height()>=full.height() || w.height()>=single.height() ||
        w.minimumSize()!=w.maximumSize()) return false;
    w.advDriveToggle->click();
    w.advFormatToggle->click();
    if (w.size()!=full) return false;
    w.devices->clear();
    Disk disk{};
    disk.size=8ULL<<30;
    disk.sector=512;
    w.disks={disk};
    w.devices->addItem("Test USB");
    auto select=[&](int id) { w.mode->setCurrentIndex(w.mode->findData(id)); };
    for (auto action : {Zero,FastZero,ToggleEsp,ResetUsb}) {
        const auto keys=action==Zero?"Alt+Z":action==FastZero?"Ctrl+Alt+Z":action==ToggleEsp?"Alt+P":"Alt+C";
        for (auto shortcut : w.findChildren<QShortcut*>())
            if (shortcut->key()==QKeySequence(keys)) shortcut->activated();
        if (w.effectiveMode()!=action || !w.start->isEnabled() || w.task!=Window::Idle ||
            w.writer.state()!=QProcess::NotRunning || w.fs->count()) return false;
    }
    select(Format);
    if (w.scheme->count()!=3 || !w.start->isEnabled()) return false;
    w.scheme->setCurrentIndex(w.scheme->findData(1));
    if (w.fs->findData("ReFS")<0) return false;
    for (bool enabled : {true,false}) {
        for (auto shortcut : w.findChildren<QShortcut*>())
            if (shortcut->key()==QKeySequence("Alt+V")) shortcut->activated();
        if (w.selectedPlan().stageDisk!=enabled) return false;
    }
    w.fs->setCurrentIndex(w.fs->findData("NTFS"));
    w.cluster->setCurrentIndex(w.cluster->findData(16384));
    w.test->setChecked(true);
    w.passes->setCurrentIndex(1);
    w.advFormatToggle->click();
    auto plan=w.selectedPlan();
    if (!plan.gpt || plan.fs!="NTFS" || plan.cluster!=16384 || plan.surfaceProfile!="2") return false;
    w.advFormatToggle->click();
    select(FreeDos);
    if (w.scheme->count()!=1 || !w.oldBios->isEnabled()) return false;
    w.oldBios->setChecked(true);
    select(Format);
    if (!w.selectedPlan().gpt || w.selectedPlan().oldBios) return false;
    select(FreeDos);
    if (!w.selectedPlan().oldBios) return false;
    w.input="fixture.iso";
    w.imageMode=Uefi;
    w.imageLive=w.imageHybrid=w.imageHasEfi=w.imageGpt=w.imageGrubNoNtfs=true;
    select(Window::ImageEntry);
    if (w.fs->findData("NTFS")>=0 || w.liveSize->isEnabled() || w.liveUnits->isEnabled()) return false;
    w.liveSlider->setValue(2);
    plan=w.selectedPlan();
    if (plan.mode!=Persistent || plan.persistence!=2048*MiB || plan.label!="persistence" ||
        plan.fs!="ext4" || plan.oldBios || plan.uefiValidation) return false;
    w.liveUnits->setCurrentIndex(0);
    if (w.liveSize->value()!=2048) return false;
    w.liveSize->setValue(0);
    if (w.effectiveMode()!=Uefi || w.liveUnits->isEnabled()) return false;
    w.selected.sector=4096;
    w.options();
    plan=w.selectedPlan();
    if (plan.sector!=4096 || !plan.gpt || plan.fs!="FAT32" || plan.cluster<4096) return false;
    w.imageGrub=w.imageLegacyGrub=true;
    w.scheme->setCurrentIndex(w.scheme->findData(0));
    plan=w.selectedPlan();
    if (plan.gpt || plan.oldBios || w.target->currentData().toString()!="MSG_033" ||
        !w.start->isEnabled()) return false;
    w.scheme->setCurrentIndex(w.scheme->findData(1));
    select(FreeDos);
    if (w.start->isEnabled() || w.scheme->count()) return false;
    select(Format);
    if (!w.start->isEnabled() || !w.selectedPlan().gpt) return false;
    w.devices->setCurrentIndex(-1);
    return !w.start->isEnabled() && !w.fs->count() && !w.scheme->count();
}

// Run only with isolated settings. No media preparation or writer calls.
inline bool checkWindowsDialog(Catalog &catalog)
{
    Media::WindowsInfo info;
    info.major=11;
    info.build=26200;
    info.editions={"Home","Pro"};
    info.editionIndexes={1,6};
    Media::Plan plan;
    QSettings().setValue("wue_mask",0x901u);
    bool passed=false;
    QTimer::singleShot(0,[&] {
        auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if (!dialog) return;
        auto option=[&](QString key)->QCheckBox* {
            for (auto box : dialog->findChildren<QCheckBox*>())
                if (box->text()==catalog(key)) return box;
            return nullptr;
        };
        auto silent=option("MSG_355"), account=option("MSG_333"), regional=option("MSG_334"),
             privacy=option("MSG_331"), smode=option("MSG_346");
        auto edition=dialog->findChild<QComboBox*>();
        auto name=dialog->findChild<QLineEdit*>();
        if (!silent || !account || !regional || !privacy || !smode || !edition || !name ||
            silent->isVisible() || silent->isChecked() || smode->isChecked()) {
            dialog->reject();
            return;
        }
        account->setChecked(true);
        name->setText("Tester");
        regional->setChecked(true);
        privacy->setChecked(true);
        bool visible=silent->isVisible() && !edition->isEnabled();
        silent->setChecked(true);
        edition->setCurrentIndex(1);
        bool selectable=edition->isEnabled() && edition->currentData().toInt()==6;
        privacy->setChecked(false);
        passed=visible && selectable && !silent->isVisible() && !silent->isChecked();
        dialog->accept();
    });
    if (!askWindowsOptions(nullptr,catalog,plan,info,true) || !passed || plan.silent ||
        !plan.requirements || plan.username!="Tester" || !plan.regional) return false;
    plan=Media::Plan{};
    plan.windowsToGo=true;
    passed=false;
    QTimer::singleShot(0,[&] {
        auto dialog=qobject_cast<QDialog*>(QApplication::activeModalWidget());
        if (!dialog) return;
        for (auto box : dialog->findChildren<QCheckBox*>()) {
            if (box->text()==catalog("MSG_332")) {
                passed=box->isChecked();
                box->setChecked(false);
            }
        }
        dialog->accept();
    });
    return askWindowsOptions(nullptr,catalog,plan,info,false) && passed && !plan.offlineDrives &&
        (QSettings().value("wue_mask").toUInt() & 0x911u)==1;
}
