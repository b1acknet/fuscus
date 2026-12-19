// SPDX-License-Identifier: GPL-3.0-or-later
// Linux counterpart of Rufus IDD_DIALOG.
#include <algorithm>
#include <cmath>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <linux/netlink.h>
#include <QApplication>
#include <QWindow>
#include <QShortcut>
#include <QDragEnterEvent>
#include <QMimeData>
#include <QStyleHints>
#include <QStandardItemModel>
#include <QCloseEvent>
#include <QCheckBox>
#include <QComboBox>
#include <QDesktopServices>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFileSystemWatcher>
#include <QFormLayout>
#include <QFrame>
#include <QFutureWatcher>
#include <QGridLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QProgressDialog>
#include <QScopedValueRollback>
#include <QPainter>
#include <QRadioButton>
#include <QPushButton>
#include <QSettings>
#include <QSocketNotifier>
#include <QSlider>
#include <QSpinBox>
#include "../../res/grub/grub_version.h"
#include "../../res/grub2/grub2_version.h"
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QTemporaryFile>
#include <QTextStream>
#include <QTimer>
#include <QToolButton>
#include <QClipboard>
#include <QUrl>
#include <QVBoxLayout>
#include <QtConcurrentRun>
#include "../resource.h"
#include "disk.h"
#include "sha256.h"

static QString digest(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return file.errorString();
    HASH_CONTEXT h;
    sha256_init(&h);
    QByteArray buffer(1024*1024, Qt::Uninitialized);
    for (;;) {
        auto n = file.read(buffer.data(), buffer.size());
        if (n < 0) return file.errorString();
        if (!n) break;
        sha256_write(&h, reinterpret_cast<const uint8_t *>(buffer.constData()), n);
    }
    sha256_final(&h);
    return QString::fromLatin1(QByteArray(reinterpret_cast<char *>(h.buf),32).toHex());
}

#include "media.h"
#include "catalog.h"
#include "taskbar.h"
#include "download.h"

static QString hashes(QString path,bool extra,const std::function<void(int)> &progress={})
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) return file.errorString();
    QCryptographicHash md5(QCryptographicHash::Md5), sha1(QCryptographicHash::Sha1),
                       sha512(QCryptographicHash::Sha512);
    HASH_CONTEXT h;
    sha256_init(&h);
    const auto size=file.size();
    int last=-1;
    while (!file.atEnd()) {
        if (Media::cancelled) return {};
        auto bytes=file.read(4*Media::MiB);
        if (bytes.isEmpty()) return file.errorString();
        md5.addData(bytes);
        sha1.addData(bytes);
        if (extra) sha512.addData(bytes);
        if (progress && size>0) {
            const int pc=int(100.0*file.pos()/size);
            if (pc!=last) progress(last=pc);
        }
        sha256_write(&h,reinterpret_cast<const uint8_t*>(bytes.constData()),bytes.size());
    }
    sha256_final(&h);
    return "MD5     "+md5.result().toHex()+"\nSHA-1   "+sha1.result().toHex()+
        "\nSHA-256 "+QByteArray(reinterpret_cast<char*>(h.buf),32).toHex()+
        (extra ? "\nSHA-512 "+sha512.result().toHex() : QByteArray());
}

// Original Rufus IDD_SELECTION dialog for the Windows User Experience options.
static bool askWindowsOptions(QWidget *parent, Catalog &catalog, Media::Plan &plan,
                              const Media::WindowsInfo &info, bool expertMode)
{
    const bool win11=info.major>=11;
    const int build=info.build;
    QDialog dlg(parent);
    dlg.setWindowTitle(catalog("MSG_327"));
    dlg.setWindowIcon(QIcon(":/rufus.ico"));
    auto layout=new QVBoxLayout(&dlg);
    layout->setContentsMargins(16,16,16,14);
    layout->setSpacing(8);
    auto top=new QHBoxLayout;
    top->setSpacing(10);
    auto icon=new QLabel;
    icon->setPixmap(QIcon(":/rufus.ico").pixmap(32,32));
    icon->setSizePolicy(QSizePolicy::Fixed,QSizePolicy::Fixed);
    top->addWidget(icon,0,Qt::AlignTop);
    auto title=new QLabel(catalog("MSG_328"));
    auto font=title->font();
    font.setPointSizeF(font.pointSizeF()+1);
    font.setBold(true);
    title->setFont(font);
    title->setWordWrap(true);
    top->addWidget(title,1);
    layout->addLayout(top);

    if (info.valid()) {
        auto details=new QLabel(QString("Windows %1 · %2 · %3").arg(info.major).arg(build).arg(info.uiLanguage));
        details->setTextFormat(Qt::PlainText);
        details->setToolTip(info.editions.join("\n").toHtmlEscaped());
        layout->addWidget(details);
    }
    // src/rufus.h UNATTEND_DEFAULT_MASK excludes S mode and silent install.
    constexpr quint32 persisted=0x16ffu;
    QSettings settings;
    quint32 saved=settings.value("wue_mask",0x15u).toUInt() & persisted;
    // Older Linux builds always isolated internal disks and never saved this bit.
    if (!settings.contains("wue_mask_version")) saved|=0x10u;
    quint32 displayed=0;
    auto addOption=[&](QString key,QString tip,quint32 bit) {
        auto box=new QCheckBox(catalog(key));
        displayed|=bit;
        box->setChecked(saved & bit);
        box->setMinimumWidth(box->sizeHint().width());
        box->setToolTip(catalog(tip));
        box->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Fixed);
        layout->addWidget(box);
        return box;
    };
    QCheckBox *requirements=nullptr, *offline=nullptr, *localAccount=nullptr,
        *regional=nullptr, *privacy=nullptr, *silent=nullptr, *noEncryption=nullptr,
        *qol=nullptr, *ms2023=nullptr, *skuSiPolicy=nullptr, *sMode=nullptr;
    QLineEdit *username=nullptr;
    QComboBox *edition=nullptr;
    auto internal=plan.windowsToGo ? addOption("MSG_332","MSG_363",0x10u) : nullptr;
    if (win11 && !plan.windowsToGo) requirements=addOption("MSG_329","MSG_360",0x1u);
    if (build>=22500) offline=addOption("MSG_330","MSG_361",0x4u);
    localAccount=addOption("MSG_333","MSG_364",0x40u);
    {
        auto row=new QHBoxLayout;
        row->setContentsMargins(24,0,0,0);
        username=new QLineEdit;
        username->setMaxLength(128);
        username->setText(QSettings().value("wue_username").toString());
        username->setToolTip(catalog("MSG_364"));
        row->addWidget(username,1);
        layout->addLayout(row);
    }
    regional=addOption("MSG_334","MSG_365",0x20u);
    privacy=addOption("MSG_331","MSG_362",0x8u);
    if (win11) {
        if (!plan.windowsToGo && !info.editions.isEmpty()) {
            silent=addOption("MSG_355","MSG_371",0x800u);
            auto row=new QHBoxLayout;
            row->setContentsMargins(24,0,0,0);
            edition=new QComboBox;
            for (int i=0;i<info.editions.size();i++)
                edition->addItem(info.editions.at(i), info.editionIndexes.value(i,i+1));
            edition->setMinimumHeight(26);
            row->addWidget(edition,1);
            layout->addLayout(row);
        }
        if (!plan.windowsToGo) noEncryption=addOption("MSG_335","MSG_366",0x80u);
        qol=addOption("MSG_324","MSG_370",0x1000u);
        if (build>=26200 && !plan.portableBiosOnly)
            ms2023=addOption("MSG_350","MSG_368",0x200u);
        if (build>=26200 && !plan.windowsToGo) {
            skuSiPolicy=addOption("MSG_323","MSG_369",0x400u);
        }
    }
    if (expertMode) sMode=addOption("MSG_346","MSG_367",0x100u);

    auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dlg);
    buttons->button(QDialogButtonBox::Ok)->setText(catalog("IDOK"));
    buttons->button(QDialogButtonBox::Cancel)->setText(catalog("MSG_007"));
    QObject::connect(buttons,&QDialogButtonBox::accepted,&dlg,&QDialog::accept);
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dlg,&QDialog::reject);
    layout->addSpacing(4);
    layout->addWidget(buttons);

    auto updateEnabled=[&] {
        username->setEnabled(localAccount->isChecked());
        // src/stdlg.c ShowSilentOption requires all three prerequisites.
        if (silent) {
            bool eligible=localAccount->isChecked() && regional->isChecked() && privacy->isChecked();
            if (!eligible) silent->setChecked(false);
            silent->setVisible(eligible);
            edition->setVisible(eligible);
            edition->setEnabled(eligible && silent->isChecked());
            if (dlg.isVisible()) dlg.adjustSize();
        }
        bool ok=buttons->button(QDialogButtonBox::Ok)->isEnabled();
        bool valid=!localAccount->isChecked() || !Media::sanitizeUsername(username->text()).isEmpty();
        if (ok!=valid) buttons->button(QDialogButtonBox::Ok)->setEnabled(valid);
    };
    for (auto box : {localAccount,regional,privacy})
        QObject::connect(box,&QCheckBox::toggled,&dlg,updateEnabled);
    if (username) QObject::connect(username,&QLineEdit::textChanged,&dlg,[updateEnabled] { updateEnabled(); });
    if (silent) QObject::connect(silent,&QCheckBox::toggled,&dlg,[updateEnabled] { updateEnabled(); });
    updateEnabled();
    dlg.setMinimumWidth(qMax(600,layout->minimumSize().width()+16));
    dlg.adjustSize();
    if (dlg.exec()!=QDialog::Accepted) return false;

    if (silent && silent->isChecked()) {
        // Original silent-install confirmation: all three statements must be accepted.
        QDialog warn(&dlg);
        warn.setWindowTitle("Fuscus");
        warn.setWindowIcon(QIcon(":/rufus.ico"));
        auto wl=new QVBoxLayout(&warn);
        wl->setContentsMargins(16,16,16,14);
        wl->setSpacing(8);
        auto text=new QLabel(catalog("MSG_356"));
        text->setWordWrap(true);
        wl->addWidget(text);
        QList<QCheckBox*> boxes;
        for (const char *key : {"MSG_372","MSG_373","MSG_374"}) {
            auto box=new QCheckBox(catalog(key));
            wl->addWidget(box);
            boxes<<box;
        }
        auto wb=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&warn);
        wb->button(QDialogButtonBox::Ok)->setText(catalog("IDOK"));
        wb->button(QDialogButtonBox::Cancel)->setText(catalog("MSG_007"));
        wb->button(QDialogButtonBox::Ok)->setEnabled(false);
        for (QCheckBox *box : boxes)
            QObject::connect(box,&QCheckBox::toggled,&warn,[wb,boxes] {
                bool all=true;
                for (QCheckBox *b : boxes) if (!b->isChecked()) all=false;
                wb->button(QDialogButtonBox::Ok)->setEnabled(all);
            });
        QObject::connect(wb,&QDialogButtonBox::accepted,&warn,&QDialog::accept);
        QObject::connect(wb,&QDialogButtonBox::rejected,&warn,&QDialog::reject);
        wl->addWidget(wb);
        warn.setMinimumWidth(520);
        warn.adjustSize();
        if (warn.exec()!=QDialog::Accepted) return false;
    }

    quint32 mask=saved & ~displayed;
    if (internal && internal->isChecked()) mask|=0x10u;
    if (requirements && requirements->isChecked()) mask|=0x1u;
    if (offline && offline->isChecked()) mask|=0x4u;
    if (privacy && privacy->isChecked()) mask|=0x8u;
    if (regional && regional->isChecked()) mask|=0x20u;
    if (localAccount && localAccount->isChecked()) mask|=0x40u;
    if (noEncryption && noEncryption->isChecked()) mask|=0x80u;
    if (sMode && sMode->isChecked()) mask|=0x100u;
    if (ms2023 && ms2023->isChecked()) mask|=0x200u;
    if (skuSiPolicy && skuSiPolicy->isChecked()) mask|=0x400u;
    if (silent && silent->isChecked()) mask|=0x800u;
    if (qol && qol->isChecked()) mask|=0x1000u;
    settings.setValue("wue_mask",mask & persisted);
    settings.setValue("wue_mask_version",1);
    plan.offlineDrives=internal && internal->isChecked();
    QSettings().setValue("wue_username",username->text().trimmed());

    plan.requirements=requirements && requirements->isChecked();
    plan.offline=offline && offline->isChecked();
    plan.privacy=privacy && privacy->isChecked();
    plan.regional=regional && regional->isChecked();
    plan.noEncryption=noEncryption && noEncryption->isChecked();
    plan.silent=silent && silent->isChecked();
    plan.qol=qol && qol->isChecked();
    plan.ms2023=ms2023 && ms2023->isChecked();
    plan.skuSiPolicy=skuSiPolicy && skuSiPolicy->isChecked();
    plan.sMode=sMode && sMode->isChecked();
    plan.username=(localAccount && localAccount->isChecked())?username->text().trimmed():QString();
    plan.edition=edition?edition->currentData().toInt():1;
    plan.major=info.major;
    plan.win11=win11;
    plan.build=build;
    plan.uiLanguage=info.uiLanguage;
    return true;
}

// Original SelectionDialog for ISOHybrid images (ISO Image vs DD Image mode).
static int askHybrid(QWidget *parent, Catalog &catalog)
{
    QDialog dlg(parent);
    dlg.setWindowTitle(catalog("MSG_274").replace("%s","ISOHybrid"));
    dlg.setWindowIcon(QIcon(":/rufus.ico"));
    auto layout=new QVBoxLayout(&dlg);
    layout->setContentsMargins(18,16,18,14);
    layout->setSpacing(10);
    QString iso=catalog("MSG_036"), dd=catalog("MSG_095");
    QString message=catalog("MSG_275");
    for (const QString &value : {iso,dd,iso,dd}) {
        int pos=message.indexOf("%s");
        if (pos>=0) message.replace(pos,2,value);
    }
    auto text=new QLabel(message);
    text->setWordWrap(true);
    text->setMinimumWidth(520);
    layout->addWidget(text);
    auto isoBtn=new QRadioButton(catalog("MSG_276").replace("%s",iso));
    auto ddBtn=new QRadioButton(catalog("MSG_277").replace("%s",dd));
    isoBtn->setChecked(true);
    layout->addWidget(isoBtn);
    layout->addWidget(ddBtn);
    auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dlg);
    buttons->button(QDialogButtonBox::Ok)->setText(catalog("IDOK"));
    buttons->button(QDialogButtonBox::Cancel)->setText(catalog("MSG_007"));
    QObject::connect(buttons,&QDialogButtonBox::accepted,&dlg,&QDialog::accept);
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dlg,&QDialog::reject);
    layout->addWidget(buttons);
    dlg.adjustSize();
    if (dlg.exec()!=QDialog::Accepted) return 0;
    return isoBtn->isChecked()?1:2;
}

// Progress bar that always paints its text centered, independent of the widget style.
class ProgressBar : public QProgressBar {
public:
    using QProgressBar::QProgressBar;
protected:
    void paintEvent(QPaintEvent *) override
    {
        QPainter p(this);
        p.setRenderHint(QPainter::Antialiasing);
        QRect r=rect().adjusted(0,0,-1,-1);
        QColor base=palette().color(QPalette::Button);
        QColor border=palette().color(QPalette::Mid);
        QColor chunk=palette().color(QPalette::Highlight);
        QColor textColor=palette().color(QPalette::ButtonText);
        p.setPen(QPen(border,1));
        p.setBrush(base);
        p.drawRoundedRect(r,3,3);
        if (maximum()>minimum()) {
            double fraction=double(value()-minimum())/double(maximum()-minimum());
            fraction=qBound(0.0,fraction,1.0);
            if (fraction>0.0) {
                QRect inner=r.adjusted(1,1,-1,-1);
                QRect fill(inner.left(),inner.top(),qMax(1,int(inner.width()*fraction)),inner.height());
                p.setPen(Qt::NoPen);
                p.setBrush(chunk);
                p.drawRoundedRect(fill,2,2);
            }
        }
        p.setPen(textColor);
        p.drawText(r,Qt::AlignCenter,text());
    }
};

static void syncCheck(QCheckBox *box,bool enable,bool forced=false)
{
    if (!enable) {
        if (!box->property("remembered").isValid())
            box->setProperty("remembered",box->isChecked());
        box->setChecked(forced);
    } else if (box->property("remembered").isValid()) {
        box->setChecked(box->property("remembered").toBool());
        box->setProperty("remembered",{});
    }
    box->setEnabled(enable);
}

static void applyColorScheme(const QString &scheme)
{
#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
    QGuiApplication::styleHints()->setColorScheme(scheme=="dark"?Qt::ColorScheme::Dark:
        scheme=="light"?Qt::ColorScheme::Light:Qt::ColorScheme::Unknown);
#else
    static const QPalette original=QApplication::palette();
    if (scheme.isEmpty()) { QApplication::setPalette(original); return; }
    const bool dark=scheme=="dark";
    const QColor text=dark?Qt::white:Qt::black;
    const QColor background=dark?QColor(48,48,48):QColor(240,240,240);
    QPalette palette(background);
    for (auto role : {QPalette::Text,QPalette::WindowText,QPalette::ButtonText})
        palette.setColor(role,text);
    palette.setColor(QPalette::Base,dark?QColor(30,30,30):Qt::white);
    palette.setColor(QPalette::Highlight,QColor(30,105,180));
    palette.setColor(QPalette::HighlightedText,Qt::white);
    QApplication::setPalette(palette);
#endif
}

class Window : public QWidget {
    friend bool checkWindowChoices(Window &);
    Catalog &t;
    static constexpr int ImageEntry=100;
    QComboBox *devices=new QComboBox, *mode=new QComboBox, *scheme=new QComboBox,
        *target=new QComboBox, *fs=new QComboBox, *cluster=new QComboBox,
        *imageOption=new QComboBox, *passes=new QComboBox;
    QLineEdit *label=new QLineEdit;
    QWidget *liveRow=new QWidget;
    QSlider *liveSlider=new QSlider(Qt::Horizontal);
    QSpinBox *liveSize=new QSpinBox;
    QComboBox *liveUnits=new QComboBox;
    bool imageGpt=false, imageGrub=false, imageLegacyGrub=false, imageGrubNoNtfs=false;
    int preferredScheme=-1, imageSyslinux=4;
    qint64 liveMiB=0;
    QCheckBox *quick=new QCheckBox, *extended=new QCheckBox, *test=new QCheckBox,
        *listUsb=new QCheckBox, *oldBios=new QCheckBox, *uefiValidation=new QCheckBox;
    ProgressBar *bar=new ProgressBar;
    TaskbarProgress taskbar{this};
    QLabel *deviceCount=nullptr, *elapsed=nullptr;
    QElapsedTimer operationTime, transferTime;
    bool altPressed=false;
    int reportMode=0;
    qint64 transferBytes=0;
    int priority=qBound(-2,QSettings().value("writer_priority",0).toInt(),2);
    QTimer statusTimeout;
    QWidget *form=new QWidget, *imageOptionRow=new QWidget;
    QWidget *advDriveBox=new QWidget, *advFormatBox=new QWidget;
    QToolButton *advDriveToggle=new QToolButton, *advFormatToggle=new QToolButton;
    QToolButton *saveBtn=new QToolButton, *hashBtn=new QToolButton, *selectBtn=new QToolButton;
    QToolButton *langBtn=new QToolButton, *aboutBtn=new QToolButton,
        *settingsBtn=new QToolButton, *logBtn=new QToolButton;
    QPushButton *start=new QPushButton, *quit=new QPushButton;
    QList<Disk> disks;
    Disk selected{};
    QString selectedPath;
    QProcess writer;
    QTimer stopWriter;
    bool writerExitedDuringPrepare=false;
    QFutureWatcher<QString> job;
    QTemporaryDir *temp=nullptr;
    QFile source;
    QStringList log, revokedLoaders;
    QPlainTextEdit *logOutput=nullptr;
    bool isoEnabled=true, downloadMode=false;
    bool dualWindows=QSettings().value("dual_windows",false).toBool();
    Media::Plan currentPlan;
    bool choosingTarget=false;
    QString backupPath, sessionError;
    enum Task { Idle, Auth, Prepare, Editions, Write, Backup, Convert, Hash } task=Idle;

    QString input, extraZip;
    int progressFd=-1, progressWriteFd=-1;
    QSocketNotifier *notifier=nullptr;
    QByteArray pending;
    QTemporaryDir helper;
    QString writerPath="/usr/lib/fuscus/writer";
    QFileSystemWatcher watcher;
    QTimer refreshTimer;
    bool session=false;
    bool imageWinPe=false, imageIsWindows=false, imageIsIso=false, imageHybrid=false, imageHasEfi=false, imageIso9660=false;
    bool imageHasBios=false, imageHasAutorun=false;
    bool imageGrubNtfs=false;
    QByteArray imageCasperLabel;
    QMap<QString,QByteArray> imageEfiFiles;
    bool imageLargeFile=false, imageNeedsNtfs=false, imageCanGo=false, imagePortableBiosOnly=false, imageLive=false, imageCasper=false;
    QString clusterFs;
    quint64 clusterCapacity=0;
    bool imagePantherUnattend=false, expertMode=false;
    Media::WindowsInfo imageInfo;
    Media::Mode imageMode=Media::Raw;
    QString imageLabel, imageIsolinuxConfig;
    QString customLabel;
    bool advDriveOpen=true, advFormatOpen=true;
    int lastDeviceCount=-1, lastModeData=-1;
    bool statusShown=false;

    QString T(const QString &key) const { return t(key); }

    void updateIcon(QToolButton *button) const
    {
        const auto name=button->property("iconName").toString();
        if (name.isEmpty()) return;
        QPixmap pixmap(":/icons/"+name+"-24.png");
        QPainter painter(&pixmap);
        painter.setCompositionMode(QPainter::CompositionMode_SourceIn);
        painter.fillRect(pixmap.rect(),palette().color(QPalette::Window).lightness()<128 ?
            Qt::white : Qt::black);
        painter.end();
        button->setIcon(QIcon(pixmap));
    }

    static int diskNumber(const QString &path)
    {
        auto name=QFileInfo(path).fileName();
        if (!name.startsWith("sd")) return 0;
        int value=0;
        for (int i=2;i<name.size();i++) {
            if (name[i]<'a' || name[i]>'z') break;
            value=value*26+(name[i].unicode()-'a');
        }
        return value;
    }

    static QString sizeText(qint64 bytes)
    {
        return QLocale().formattedDataSize(bytes,1,QSettings().value("size_iec",false).toBool()?
            QLocale::DataSizeIecFormat:QLocale::DataSizeTraditionalFormat);
    }

    static QString modelText(const Disk &d)
    {
        return QString::fromUtf8(d.model).trimmed();
    }

    QString deviceLabel(const Disk &d) const
    {
        QString model=modelText(d);
        if (model.isEmpty()) model=T("MSG_045");
        QString text=T("MSG_046");
        int pos=text.indexOf("%s");
        if (pos>=0) text.replace(pos,2,model);
        pos=text.indexOf("%d");
        if (pos>=0) text.replace(pos,2,QString::number(diskNumber(QString::fromLatin1(d.path))));
        pos=text.indexOf("%s");
        if (pos>=0) text.replace(pos,2,sizeText(d.size));
        return text;
    }

    QString deviceTooltip(const Disk &d) const
    {
        QString model=modelText(d);
        if (model.isEmpty()) model=T("MSG_045");
        return model+" ("+sizeText(d.size)+")";
    }

    static QString decodeLabel(QString name)
    {
        QByteArray result;
        for (int i=0;i<name.size();i++) {
            if (name.at(i)=='\\' && i+3<name.size() && name.at(i+1)=='x') {
                bool ok=false;
                int value=name.mid(i+2,2).toInt(&ok,16);
                if (ok) { result.append(char(value)); i+=3; continue; }
            }
            result.append(name.at(i).toLatin1());
        }
        return QString::fromUtf8(result);
    }

    // GetDriveLabel(): read the current partition label from /dev/disk/by-label (no device I/O).
    QString existingDeviceLabel(const Disk &d) const
    {
        QDir byLabel("/dev/disk/by-label");
        const QString device=QString::fromLatin1(d.path);
        for (const QString &entry : byLabel.entryList(QDir::AllEntries|QDir::System|QDir::NoDotAndDotDot)) {
            QFileInfo info(byLabel.filePath(entry));
            QString target=info.symLinkTarget();
            if (target==device || (target.startsWith(device) && target.size()>device.size() &&
                target.at(device.size()).isDigit()))
                return decodeLabel(entry);
        }
        return QString();
    }

    // SetProposedLabel() from rufus.c: ISO label, else current drive label, else size.
    QString proposedLabel() const
    {
        if (mode->currentData().toInt()==ImageEntry && !imageLabel.isEmpty())
            return imageLabel;
        if (selectedPath.isEmpty()) return QString();
        QString existing=existingDeviceLabel(selected);
        if (!existing.isEmpty() && existing.compare("NO_LABEL",Qt::CaseInsensitive)!=0 &&
            existing.compare(T("MSG_207"),Qt::CaseInsensitive)!=0)
            return existing;
        double hr=double(selected.size);
        int suffix=0;
        while (suffix<5 && hr>=1000.0) { hr/=1000.0; suffix++; }
        QString unit=T(QString("MSG_0%1").arg(20+suffix));
        if (suffix==0) return QString("%1 %2").arg(int(hr)).arg(unit);
        if (hr<8) {
            bool nearly=std::fabs(hr*10.0-std::floor(hr+0.5)*10.0)<0.5;
            return (nearly?QString::number(hr,'f',0):QString::number(hr,'f',1))+" "+unit;
        }
        quint16 v=quint16(hr), t=1;
        while (t<v) t<<=1;
        int shown=std::fabs(1.0-hr/double(t))<0.05 ? int(t) : int(hr);
        return QString("%1 %2").arg(shown).arg(unit);
    }

    bool extractLiveImage() const
    {
        return selected.sector==4096 || !imageHybrid;
    }

    bool canPersist() const
    {
        return imageLive && (selected.sector==512 || selected.sector==4096) &&
            (!extractLiveImage() || (imageHasEfi && (!imageLargeFile || imageGrubNtfs)));
    }

    Media::Mode effectiveMode() const
    {
        if (mode->currentData().toInt()==ImageEntry) {
            if (liveMiB && canPersist()) return Media::Persistent;
            if (imageIsWindows && imageOption->currentData().toInt()==Media::Portable)
                return Media::Portable;
            return imageMode;
        }
        return Media::Mode(mode->currentData().toInt());
    }

    QString compactImageName() const
    {
        if (input.isEmpty() || !Media::needsImage(effectiveMode()))
            return mode->currentText();
        return QFileInfo(input).fileName();
    }

    void appendLog(const QString &entry)
    {
        log<<entry;
        if (logOutput) logOutput->appendPlainText(entry);
    }

    void message(QString text)
    {
        appendLog(QTime::currentTime().toString()+"  "+text);
        bar->setFormat(text);
    }

    // PrintStatus() from rufus.c: text in the status line under the progress bar.
    void statusMessage(QString text)
    {
        appendLog(QTime::currentTime().toString()+"  "+text);
        deviceCount->setToolTip(text);
        deviceCount->setText(fontMetrics().elidedText(text,Qt::ElideMiddle,deviceCount->width()));
        statusShown=true;
        statusTimeout.start(3500);
    }

    void sendPriority()
    {
        const char level=char('2'+priority);
        if (progressFd>=0 && ::send(progressFd,&level,1,MSG_NOSIGNAL|MSG_DONTWAIT)!=1)
            appendLog(QString::fromLocal8Bit(strerror(errno)));
    }

    void showTransfer()
    {
        const int pc=bar->value();
        const auto ms=transferTime.isValid()?transferTime.elapsed():0;
        QString text=task==Prepare?T("MSG_348").replace("%s","%p%"):QString("%p%");
        if (pc>0 && pc<100 && ms>0) {
            if (reportMode==1 && transferBytes>0)
                text=sizeText(qint64(double(transferBytes)*pc*10/ms))+"/s";
            else if (reportMode==2) {
                const auto seconds=ms*(100-pc)/pc/1000;
                text=QString("≈ %1:%2:%3").arg(seconds/3600,2,10,QChar('0'))
                    .arg(seconds/60%60,2,10,QChar('0')).arg(seconds%60,2,10,QChar('0'));
            }
        }
        bar->setFormat(text);
    }

    void setIndeterminate()
    {
        bar->setRange(0,0);
        taskbar.set(-1);
    }

    void transferProgress(int percent)
    {
        if (percent<0) {
            transferTime.invalidate();
            setIndeterminate();
            return;
        }
        if (!transferTime.isValid() || percent<bar->value()) transferTime.start();
        bar->setRange(0,100);
        bar->setValue(percent);
        showTransfer();
    }

    void disconnectProgress()
    {
        if (notifier) { notifier->setEnabled(false); notifier->deleteLater(); notifier=nullptr; }
        if (progressFd>=0) { ::close(progressFd); progressFd=-1; }
        if (progressWriteFd>=0) { ::close(progressWriteFd); progressWriteFd=-1; }
        pending.clear();
    }

    bool openProgress()
    {
        int sockets[2];
        if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,sockets)) return false;
        progressFd=sockets[0];
        progressWriteFd=sockets[1];
        if (priority) sendPriority();
        notifier=new QSocketNotifier(progressFd,QSocketNotifier::Read,this);
        connect(notifier,&QSocketNotifier::activated,this,[this] { readProgress(); });
        return true;
    }

    void readProgress()
    {
        char data[4096];
        auto count=::read(progressFd,data,sizeof data);
        if (count<=0) { if (notifier) notifier->setEnabled(false); return; }
        pending.append(data,count);
        for (;;) {
            int end=pending.indexOf('\n');
            if (end<0) break;
            QByteArray line=pending.left(end).trimmed();
            pending.remove(0,end+1);
            if (line=="PRIORITY_ERROR") {
                statusMessage(t.locale.startsWith("ru")?"Не удалось изменить приоритет":"Could not change priority");
                continue;
            }
            if (line=="READY") { onWriterReady(); continue; }
            if (line.startsWith("ISO /run/fuscus-")) {
                onIsoMounted(QString::fromLocal8Bit(line.mid(4)));
                continue;
            }
            if (line=="PERSISTENCE" && task==Write && currentPlan.mode==Media::Persistent) {
                state(Write,T("MSG_233"));
                setIndeterminate();
                continue;
            }
            if (line.startsWith("WIPE ") && directIso && task==Auth) {
                bar->setRange(0,100);
                bar->setValue(line.mid(5).toInt());
                bar->setFormat(T("MSG_217").replace("%s","%p%"));
                continue;
            }
            bool ok=false;
            int pc=line.toInt(&ok);
            if (!ok) continue;
            if (pc<0) {
                transferTime.invalidate();
                bar->setRange(0,100);
                bar->setValue(-pc-1);
                bar->setFormat(T("IDC_BAD_BLOCKS"));
            } else if (task==Write || task==Backup) {
                transferProgress(pc);
            }
        }
    }

    void updateDevice()
    {
        int index=devices->currentIndex();
        if (Media::maintenance(effectiveMode()) &&
            (index<0 || index>=disks.size() || disks.at(index).seq!=selected.seq ||
             strcmp(disks.at(index).path,selected.path))) {
            mode->setCurrentIndex(1);
            setBootOptions();
        }
        if (index>=0 && index<disks.size()) {
            selected=disks.at(index);
            selectedPath=selected.path;
            devices->setToolTip(deviceTooltip(selected));
        } else {
            selected=Disk{};
            selectedPath.clear();
            devices->setToolTip(QString());
        }
        options();
    }

    void updateCount(int count, bool force=false)
    {
        if (!force && statusShown) return;
        lastDeviceCount=count;
        statusShown=true;
        deviceCount->setToolTip({});
        deviceCount->setText(T(count==1?"MSG_208":"MSG_209").replace("%d",QString::number(count)));
    }

    void updateStartState()
    {
        Media::Mode m=effectiveMode();
        bool ok=task==Idle && devices->currentIndex()>=0 &&
            devices->currentIndex()<disks.size();
        if (Media::needsImage(m)) ok=ok && !input.isEmpty();
        if (!Media::maintenance(m) && m!=Media::Raw && m!=Media::Compressed)
            ok=ok && scheme->currentIndex()>=0 && fs->currentIndex()>=0 && cluster->currentIndex()>=0;
        if (m==Media::Uefi && !imageHasEfi && !imageGrub && !imageHybrid) ok=false;
        if (m==Media::Shell && Media::efiArchitecture(input).isEmpty()) ok=false;
        if (m==Media::Raw) {
            const QFileInfo raw(input);
            if (raw.size()<=0 || raw.size()>qint64(selected.size) ||
                QStringList{"wim","esd","swm"}.contains(raw.suffix().toLower())) ok=false;
        }
        start->setEnabled(ok);
    }

    // SetBootOptions (src/rufus.c). Keep item IDs independent of translated labels.
    QString actionName(Media::Mode m) const
    {
        if (m==Media::ResetUsb) return t.locale.startsWith("ru")?"Сброс USB-устройства":"Reset USB device";
        if (m==Media::ToggleEsp) return "GPT #1 FAT · ESP ↔ Basic Data";
        return T(m==Media::Zero?"MSG_286":"MSG_306").replace("%s","USB");
    }

    void setBootOptions()
    {
        QSignalBlocker block(mode);
        int old=mode->currentIndex()<0?ImageEntry:mode->currentData().toInt();
        mode->clear();
        mode->addItem(T("MSG_279"),int(Media::Format));
        mode->addItem(input.isEmpty()?T("MSG_281").replace("%s",T("MSG_280")):QFileInfo(input).fileName(),ImageEntry);
        mode->addItem("MS-DOS",int(Media::MsDos));
        mode->addItem("FreeDOS",int(Media::FreeDos));
        if (advDriveOpen) {
            mode->addItem("Syslinux 4.07",int(Media::Syslinux4));
            mode->addItem("Syslinux 6.04",int(Media::Syslinux6));
            mode->addItem("ReactOS",int(Media::ReactOS));
            mode->addItem(QFileInfo::exists("/usr/lib/grub/i386-pc/normal.mod")?
                "Grub 2":"Grub " GRUB2_PACKAGE_VERSION,int(Media::Grub2));
            mode->addItem("Grub4DOS " GRUB4DOS_VERSION,int(Media::Grub4Dos));
            mode->addItem("UEFI:NTFS",int(Media::UefiNtfs));
        }

        if (Media::maintenance(Media::Mode(old))) mode->addItem(actionName(Media::Mode(old)),old);
        mode->setCurrentIndex(mode->findData(old)<0?1:mode->findData(old));
    }

    // SetPersistenceSize / IDC_PERSISTENCE_UNITS in src/rufus.c.
    void updatePersistence()
    {
        QSignalBlocker slider(liveSlider), spin(liveSize), units(liveUnits);
        const qint64 isoMiB=(QFileInfo(input).size()+Media::MiB-1)/Media::MiB;
        const qint64 reserved=extractLiveImage()?
            qMax<qint64>(320,isoMiB+8+isoMiB/64)+2+
                (imageLargeFile?Media::uefiNtfsEspSize(selected.sector)/Media::MiB:0):isoMiB+(imageGpt?1:0);
        qint64 capacity=qint64(selected.size)/Media::MiB-reserved;
        capacity=qMax<qint64>(0,capacity);
        liveMiB=qMin(liveMiB,capacity);
        if (liveMiB<256) liveMiB=0;
        int unit=liveUnits->currentData().toInt();
        const qint64 driveMiB=selected.size/Media::MiB;
        if (unit<1 || unit>capacity || liveMiB%unit || (unit>1 && driveMiB<2*unit)) unit=0;
        liveUnits->clear();
        for (int i=0,n=1;i<3;i++,n*=1024) {
            if (i && (driveMiB<2*n || n>capacity)) break;
            liveUnits->addItem(T(QString("MSG_0%1").arg(22+i)),n);
            if (liveMiB%n)
                static_cast<QStandardItemModel*>(liveUnits->model())->item(i)->setEnabled(false);
        }
        // SetPersistenceSize proposes the largest unit with more than seven steps.
        if (!unit) {
            unit=1;
            for (int i=1;i<liveUnits->count();++i) {
                int n=liveUnits->itemData(i).toInt();
                if (driveMiB>7*n && liveMiB%n==0) unit=n;
            }
        }
        liveUnits->setCurrentIndex(liveUnits->findData(unit));
        int max=int(qMin<qint64>(INT_MAX,capacity/unit));
        liveSize->setRange(0,max);
        liveSlider->setRange(0,max);
        liveSlider->setValue(int(liveMiB/unit));
        liveSize->setValue(liveSlider->value());
        liveRow->setEnabled(task==Idle && canPersist() && capacity>=256);
        liveSize->setEnabled(liveMiB!=0);
        liveUnits->setEnabled(liveMiB!=0);
    }

    void options()
    {
        using namespace Media;
        bool hasDevice=devices->currentIndex()>=0 && devices->currentIndex()<disks.size();
        int modeData=mode->currentData().toInt();
        bool imagePending=modeData==ImageEntry && input.isEmpty();
        bool active=hasDevice && !imagePending;
        bool showImageOption=imageCanGo && modeData==ImageEntry && hasDevice;
        const bool portableSector=selected.sector==512 ||
            (selected.sector==4096 && !imagePortableBiosOnly && imageInfo.build>=10240);
        const bool canGo=showImageOption && portableSector && selected.size>=32ULL*1024*MiB;
        if (!canGo) {
            QSignalBlocker block(imageOption);
            imageOption->setCurrentIndex(0);
        }
        imageOptionRow->setVisible(showImageOption);
        bool live=canPersist() && modeData==ImageEntry && hasDevice;
        liveRow->setVisible(live);
        if (live) updatePersistence();
        form->layout()->setSpacing((showImageOption || live) ? 1 : 3);

        Mode m=effectiveMode();
        bool dd=!imagePending && (m==Raw || m==Compressed || (m==Uefi && !imageHasEfi && !imageGrub && imageHybrid));
        bool fixed=dd || m==Persistent;
        bool modeChanged=lastModeData!=int(m);
        lastModeData=int(m);
        const bool fourK=selected.sector==4096;
        const bool extracted=m==Persistent && extractLiveImage();
        const bool configurable=active && !maintenance(m) && !dd && (selected.sector==512 || (fourK && native4k(m)));
        QSignalBlocker blockScheme(scheme), blockFs(fs), blockCluster(cluster);
        // SetPartitionSchemeAndTargetSystem. The portable writer uses a GPT ESP.
        int previous=scheme->currentIndex()<0 ? -1 : scheme->currentData().toInt();
        scheme->clear();
        target->clear();
        if (configurable) {
            const bool efiMbr=m==Shell || (m==Uefi && imageHasEfi);
            const bool legacy4k=bios4k(m) || (m==Uefi && imageGrub);
            if ((!fourK || m==Format || efiMbr || legacy4k) &&
                !(fourK && legacy4k && (selected.size>0xffffffffULL*512 || (m==Isolinux && imageSyslinux<0))) && (m!=Portable || (imageHasBios && imageInfo.portableArch!="arm64")) && !(m==Persistent && (imageGpt || extracted)) &&
                !(m==Windows && !imageHasBios && imageHasEfi) &&
                selected.size<=(1ULL<<32)*selected.sector) scheme->addItem("MBR",0);
            if (!biosOnly(m) && (m!=Portable || !imagePortableBiosOnly) && (m!=Uefi || imageHasEfi) &&
                (m!=Persistent || imageGpt || extracted) && (m!=Windows || imageHasEfi)) scheme->addItem("GPT",1);
            if (m==Format) scheme->addItem("Super Floppy Disk",2);
            if (modeChanged || previous<0)
                previous=(m==Format || (m==Uefi && imageHybrid) || (m==Windows && dualWindows))?0:1;
            if (fourK && efiMbr && preferredScheme<0) previous=1;
            if (preferredScheme>=0 && scheme->findData(preferredScheme)>=0)
                previous=preferredScheme;
            int pos=scheme->findData(previous);
            if (pos>=0) scheme->setCurrentIndex(pos);
        }
        bool gpt=scheme->currentData().toInt()==1;
        const bool dual=m==Windows && dualWindows && imageHasEfi && imageHasBios && !gpt;
        if (scheme->count()) {
            QString key="MSG_032";
            if (dual || (m==Portable && !gpt && !imagePortableBiosOnly) || m==Format || (m==Uefi && imageGrub && imageHasEfi && !gpt) || (m==Persistent && !extracted && imageHasEfi && imageGrub))
                key="MSG_033";
            else if (biosOnly(m) || (m==Portable && imagePortableBiosOnly) || (m==Uefi && !imageHasEfi) || (m==Persistent && !imageHasEfi) || (m==Windows && !gpt))
                key="MSG_031";
            target->addItem(T(key),key);
        }
        scheme->setEnabled(task==Idle && scheme->count()>1);
        target->setEnabled(task==Idle && target->count()>0);

        // SetAllowedFileSystems, SetFSFromISO and SetClusterSizes.
        QString defaultFs;
        if (m==Windows || m==Uefi) defaultFs=(fourK && m==Windows?imageNeedsNtfs:imageLargeFile)?"NTFS":"FAT32";
        else if (m==Isolinux || m==FreeDos || m==MsDos || m==ReactOS || m==Shell) defaultFs="FAT32";
        QString preferred=modeChanged ? defaultFs : fs->currentData().toString();
        fs->clear();
        if (scheme->count()) {
            const auto allowedFileSystems=extracted?QStringList{imageLargeFile?"NTFS":"FAT32"}:
                fileSystems(m,gpt || dual,imageNeedsNtfs,advFormatOpen);
            for (const QString &name : allowedFileSystems) {
                if (fourK) {
                    const bool loader=(m==UefiNtfs || ((m==Windows || m==Uefi || m==Persistent) && name=="NTFS"));
                    if (loader && selected.size<uefiNtfsEspSize(selected.sector)+16*MiB) continue;
                    if (!loader && m!=Grub2 && m!=Format && m!=Portable && !name.startsWith("FAT")) continue;
                }
                if (m==Uefi && imageGrubNoNtfs && name=="NTFS") continue;
                if (name=="UDF" && !QFileInfo("/usr/sbin/mkudffs").isExecutable() &&
                    !QFileInfo(qEnvironmentVariable("FUSCUS_APPDIR")+"/tools/mkudffs").isExecutable()) continue;
                auto allowed=clusterSizes(name,selected.size,selected.sector).allowed;
                if (m==MsDos) allowed&=~65536u;
                if (!allowed) continue;
                if (m==Windows && (dual || imageLargeFile) && name=="FAT16") continue;
                QString title=name=="ReFS"?QStringLiteral("ReFS (WinPE x64)"):name;
                if (name=="FAT32" && (selected.size>32ULL*1024*MiB || QSettings().value("large_fat",false).toBool())) title="Large FAT32";
                fs->addItem(title,name);
            }
        }
        if (fs->count()) {
            const int fallback=qMax(0,fs->findData(defaultFs));
            fs->setItemText(fallback,T("MSG_030").replace("%s",fs->itemText(fallback)));
            const int index=fs->findData(preferred);
            fs->setCurrentIndex(index<0 ? fallback : index);
        }
        const QString fileSystem=fs->currentData().toString();
        fs->setEnabled(task==Idle && !fixed && m!=Portable && fs->count()>0);
        auto sizes=clusterSizes(fileSystem,selected.size,selected.sector);
        // BootCheck: DOS cannot boot from a volume with 64 KiB clusters.
        if (m==MsDos) sizes.allowed&=~65536u;
        unsigned chosen=cluster->currentData().toUInt();
        if (modeChanged || fileSystem!=clusterFs || clusterCapacity!=selected.size)
            chosen=sizes.preferred;
        clusterFs=fileSystem;
        clusterCapacity=selected.size;
        cluster->clear();
        if (sizes.allowed==1 || m==Portable || m==Persistent) {
            if (!fileSystem.isEmpty()) cluster->addItem(T("MSG_029"),0);
        } else {
            for (unsigned n=512;n<=32*MiB;n<<=1) {
                if (!(sizes.allowed&n)) continue;
                unsigned unit=n<=8192?1:n<=8*MiB?1024:MiB;
                QString title=QString::number(n/unit)+" "+T(unit==1?"MSG_026":unit==1024?"MSG_027":"MSG_028");
                if (n==sizes.preferred) title=T("MSG_030").replace("%s",title);
                cluster->addItem(title,int(n));
            }
            int pos=cluster->findData(int(chosen));
            if (pos>=0) cluster->setCurrentIndex(pos);
        }
        cluster->setEnabled(task==Idle && cluster->count()>1);
        label->setEnabled(active && !fixed && task==Idle);
        if (m==Persistent && active && !extracted) label->setText(imageCasper?(imageCasperLabel=="writable"?"writable":"casper-rw"):"persistence");
        else if (!active || dd) label->clear();
        else label->setText(customLabel.isNull()?proposedLabel():customLabel);

        // Rufus EnableBootOptions: preserve preferences while waiting for media.
        const bool ready=active && task==Idle;
        const bool iso=modeData==ImageEntry && imageIsIso;
        const bool format=ready && configurable && fs->count()>0;
        const bool files=fileSystem.startsWith("FAT") || fileSystem=="NTFS";
        imageOption->setEnabled(ready && canGo);
        if (ready) {
            const bool largeFat=format && fileSystem=="FAT32" && (selected.size>32LL*1024*Media::MiB || QSettings().value("large_fat",false).toBool());
            syncCheck(quick,format && !largeFat,largeFat);
            syncCheck(extended,format && files && m!=Media::Portable && m!=Media::Persistent &&
                !(iso && imageHasAutorun));
        } else {
            quick->setEnabled(false);
            extended->setEnabled(false);
        }
        test->setEnabled(ready && !maintenance(m));
        passes->setEnabled(ready && !maintenance(m));
        listUsb->setEnabled(task==Idle);
        syncCheck(oldBios,format && !gpt && !fourK && ((biosOnly(m) && m!=Grub2) ||
            (m==Media::Windows && imageHasBios && !(dual && fileSystem=="NTFS")) ||
            (m==Media::Uefi && imageLegacyGrub && fileSystem.startsWith("FAT"))));
        syncCheck(uefiValidation,format && iso && imageHasEfi &&
            (m==Media::Uefi || extracted || (m==Media::Windows && (gpt || dual))));

        saveBtn->setEnabled(hasDevice && task==Idle);
        hashBtn->setEnabled(mode->currentData().toInt()==ImageEntry && !input.isEmpty() && task==Idle);
        selectBtn->setEnabled(task==Idle);
        mode->setEnabled(task==Idle);
        devices->setEnabled(task==Idle);
        updateStartState();
        fitContentHeight();
    }

    bool geometryReady=false;
    void fitContentHeight()
    {
        if (!geometryReady) return;
        form->layout()->invalidate();
        form->layout()->activate();
        form->updateGeometry();
        layout()->invalidate();
        setFixedHeight(layout()->sizeHint().height());
        layout()->activate();
    }

    void watchBlockEvents()
    {
        // Only request a rescan. Device identity still comes from inspect_full.
        int fd=socket(AF_NETLINK,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,NETLINK_KOBJECT_UEVENT);
        if (fd<0) return;
        sockaddr_nl addr{};
        addr.nl_family=AF_NETLINK;
        addr.nl_groups=1;
        if (bind(fd,reinterpret_cast<sockaddr *>(&addr),sizeof addr)<0) { ::close(fd); return; }
        auto events=new QSocketNotifier(fd,QSocketNotifier::Read,this);
        connect(events,&QObject::destroyed,[fd] { ::close(fd); });
        auto settle=new QTimer(events);
        settle->setSingleShot(true);
        connect(settle,&QTimer::timeout,this,[this] { refresh(); });
        connect(events,&QSocketNotifier::activated,this,[fd,settle] {
            char data[8192];
            sockaddr_nl from{};
            for (int i=0;i<64;++i) {
                socklen_t size=sizeof from;
                auto n=recvfrom(fd,data,sizeof data,0,reinterpret_cast<sockaddr *>(&from),&size);
                if (n<=0) break;
                if (!from.nl_pid && QByteArray::fromRawData(data,n).split(0).contains("SUBSYSTEM=block"))
                    settle->start(100);
            }
        });
    }

    bool virtualDisks=false,vmwareDisks=false,removableDisks=false;
    QStringList inventoryRows;

    QStringList readOnlyDevices() const
    {
        if (!virtualDisks && !vmwareDisks && !removableDisks) return {};
        QStringList rows;
        for (const auto &name : QDir("/sys/block").entryList(QDir::Dirs|QDir::NoDotAndDotDot)) {
            const auto path=QFileInfo("/sys/block/"+name).canonicalFilePath();
            if (path.isEmpty() || path.contains("/usb")) continue;
            auto fieldValue=[&](QString field) {
                QFile file(path+"/"+field);
                return file.open(QIODevice::ReadOnly)?QString::fromLocal8Bit(file.read(256)).simplified():QString();
            };
            const auto model=fieldValue("device/vendor")+" "+fieldValue("device/model");
            const bool vmware=model.contains("vmware",Qt::CaseInsensitive);
            const bool virt=vmware || path.contains("/virtio") || name.startsWith("nbd") ||
                name.startsWith("loop") || model.contains(QRegularExpression("QEMU|VBOX|Virtual Disk",QRegularExpression::CaseInsensitiveOption));
            const auto sectors=fieldValue("size").toULongLong();
            const bool visible=(virtualDisks && virt) || (vmwareDisks && vmware) ||
                (removableDisks && !virt && fieldValue("removable")=="1");
            if (!sectors || !visible) continue;
            rows<<QString("/dev/%1 · %2 MiB · %3").arg(name).arg(sectors/2048).arg(model);
        }
        return rows;
    }

    void refresh(bool force=false)
    {
        if (choosingTarget || (task!=Idle && !force)) return;
        QList<Disk> found;
        bool includeHdd=listUsb->isChecked();
        for (const QString &name : QDir("/sys/block").entryList({"sd*"}, QDir::Dirs)) {
            Disk d{};
            const bool eligible=inspect_full(name.toLatin1().constData(),&d,includeHdd);
            if (force && QSettings().value("usb_debug",false).toBool()) {
                const auto sys=name.toLatin1();
                const auto path=QFileInfo("/sys/block/"+name).canonicalFilePath();
                if (path.contains("/usb")) {
                    const auto physical=number(sys.constData(),"queue/physical_block_size");
                    const auto minimum=number(sys.constData(),"queue/minimum_io_size");
                    const auto removable=number(sys.constData(),"removable");
                    const auto ro=number(sys.constData(),"ro");
                    appendLog(QString("%1 — %2, LBA %3, physical %4, min I/O %5, removable %6, ro %7, diskseq %8")
                        .arg(name,eligible?QString::fromLocal8Bit(d.model).trimmed():T("MSG_061"))
                        .arg(number(sys.constData(),"queue/logical_block_size")).arg(physical)
                        .arg(minimum).arg(removable).arg(ro).arg(number(sys.constData(),"diskseq")));
                }
            }
            if (eligible) found.append(d);
        }
        std::sort(found.begin(),found.end(),[](const Disk &a,const Disk &b) {
            return a.size<b.size;
        });
        const auto extra=readOnlyDevices();
        bool changed=found.size()!=disks.size() || extra!=inventoryRows;
        if (!changed) for (int i=0;i<found.size();i++) {
            const Disk &a=found.at(i), &b=disks.at(i);
            if (strcmp(a.path,b.path) || a.seq!=b.seq || a.size!=b.size || a.sector!=b.sector ||
                strcmp(a.model,b.model)) { changed=true; break; }
        }
        if (!changed && !force) { updateCount(found.size()); return; }
        QString keep=selectedPath;
        if (keep.isEmpty() && devices->currentIndex()>=0 && devices->currentIndex()<disks.size())
            keep=QString::fromLatin1(disks.at(devices->currentIndex()).path);
        disks=found;
        inventoryRows=extra;
        {
            QSignalBlocker blocker(devices);
            devices->clear();
            for (const Disk &d : disks) devices->addItem(deviceLabel(d));
            // Append inspection-only items outside the writer's list of disks.
            for (const auto &row : inventoryRows) {
                devices->addItem(row+(t.locale.startsWith("ru")?" · только просмотр":" · read only"));
                static_cast<QStandardItemModel*>(devices->model())->item(devices->count()-1)->setEnabled(false);
            }
            int selectedIndex=0;
            if (!keep.isEmpty())
                for (int i=0;i<disks.size();i++)
                    if (QString::fromLatin1(disks.at(i).path)==keep) { selectedIndex=i; break; }
            devices->setCurrentIndex(disks.isEmpty()?-1:selectedIndex);
        }
        updateCount(disks.size(), true);
        updateDevice();
    }

    void updateArrow(QToolButton *button,bool open) const
    {
        QPixmap arrow(12,12);
        arrow.fill(Qt::transparent);
        QPainter painter(&arrow);
        painter.setRenderHint(QPainter::Antialiasing);
        painter.setPen(QPen(palette().color(QPalette::WindowText),1.6));
        painter.drawPolyline(QPolygonF{{2.,open?8.:4.},{6.,open?4.:8.},{10.,open?8.:4.}});
        painter.end();
        button->setIconSize(arrow.size());
        button->setIcon(QIcon(arrow));
        button->setStyleSheet("QToolButton { border: none; padding: 0px; text-align: left; color: "+
            palette().color(QPalette::WindowText).name()+"; }");
    }

    void setExpander(QToolButton *button, QWidget *box, bool open,
                     const QString &description, const QString &showKey, const QString &hideKey)
    {
        updateArrow(button,open);
        button->setText(T(open?hideKey:showKey).replace("%s",T(description)));
        box->setVisible(open);
        options();
    }

    void detect(const QString &path)
    {
        input=path;
        revokedLoaders.clear();
        imageWinPe=imageIsWindows=false;
        imageIsIso=imageIso9660=false;
        imageHybrid=false;
        imageHasEfi=imageHasBios=imageHasAutorun=false;
        imageGrubNtfs=false;
        imageCasperLabel.clear();
        imageEfiFiles.clear();
        imagePortableBiosOnly=imageLargeFile=imageNeedsNtfs=imageCanGo=imageLive=imageCasper=imageGpt=imageGrub=imageLegacyGrub=imageGrubNoNtfs=false;
        liveMiB=0;
        { QSignalBlocker block(liveUnits); liveUnits->clear(); }
        imageLabel.clear();
        imageIsolinuxConfig.clear();
        imageMode=Media::Raw;
        imageInfo=Media::WindowsInfo();
        imagePantherUnattend=false;
        imageSyslinux=4;
        auto ext=QFileInfo(path).suffix().toLower();
        if (Media::compressedExtension(ext)) {
            imageMode=Media::Compressed;
            return;
        }
        if (ext=="efi") {
            imageMode=Media::Shell;
            QStringList diagnostics;
            revokedLoaders=Media::Revocation::scan(path,{},true,&diagnostics);
            for (const auto &entry : diagnostics) appendLog(entry);
            return;
        }
        QFile iso(path);
        if (!iso.open(QIODevice::ReadOnly)) return;
        auto header=iso.read(64*2048);
        if (!isoEnabled || !Download::validImage(path,false)) return;
        imageIsIso=true;
        for (int pos=32768;pos+2048<=header.size();pos+=2048) {
            if (header.at(pos)!=1 || header.mid(pos+1,5)!="CD001") continue;
            imageIso9660=true;
            imageLabel=QString::fromLatin1(header.mid(pos+40,32).split('\0').first()).trimmed();
            break;
        }
        imageHybrid=(header.mid(510,2)==QByteArray::fromHex("55aa") || QSettings().value("ignore_marker",false).toBool()) &&
            (header.mid(512,8)=="EFI PART" || header.mid(446,64)!=QByteArray(64,0));
        // ISOHybrid images stay in ISO mode until the user chooses ISO or DD at START.
        imageMode=Media::Uefi;
        QString binary=qEnvironmentVariable("FUSCUS_APPDIR")+"/tools/7z";
        QProcess listing;
        listing.start(QFileInfo(binary).isExecutable()?binary:"7z",{"l","-ba","--",path});
        if (!listing.waitForFinished(15000)) {
            listing.kill();
            listing.waitForFinished();
            if (imageHybrid) imageMode=Media::Raw;
            return;
        }
        if (listing.exitStatus()!=QProcess::NormalExit || listing.exitCode()!=0) {
            appendLog(QString::fromLocal8Bit(listing.readAllStandardError()).right(500));
            if (imageHybrid) imageMode=Media::Raw;
            return;
        }
        auto names=listing.readAllStandardOutput().toLower();
        bool popOs=false,brokenX64=false;
        for (const auto &line : names.split('\n')) {
            auto entry=line.trimmed();
            auto fields=entry.simplified().split(' ');
            if (fields.size()>=6 && fields.at(3).toULongLong()>=4294967296ULL) {
                imageLargeFile=true;
                if (!entry.endsWith(" sources/install.wim") && !entry.endsWith(" sources/install.esd"))
                    imageNeedsNtfs=true;
            }
            if (fields.value(5).startsWith("casper") && fields.value(5).contains('/')) {
                imageCasper=true;
                if (fields.value(5).contains("pop-os")) popOs=true;
            }
            if (entry.endsWith(" bootmgr")) imageHasBios=true;
            if (entry.endsWith(" autorun.inf") || entry.endsWith(" autorun.ico") || entry.endsWith(" rufus.ico")) imageHasAutorun=true;
            if (entry.endsWith(" efi/boot/bootx64.efi") && fields.value(3).toULongLong()<256) {
                brokenX64=true;
                continue;
            }
            for (const auto &arch : {"x64","ia32","aa64","arm","riscv64","loongarch64"})
                if (entry.endsWith(QByteArray(" efi/boot/boot")+arch+".efi")) imageHasEfi=true;
        }
        if (!imageHasEfi || brokenX64) {
            imageEfiFiles=Media::embeddedEfi(path,names,brokenX64);
            if (!imageEfiFiles.isEmpty()) {
                imageHasEfi=true;
                appendLog(tr("Found EFI boot files in an embedded FAT image."));
            }
        }
        imageGpt=header.mid(512,8)=="EFI PART";
        imageLegacyGrub=names.contains(" boot/grub/i386-pc/normal.mod") && names.contains(" boot/grub/grub.cfg");
        imageGrub=imageLegacyGrub ||
            (names.contains(" boot/grub2/i386-pc/normal.mod") && names.contains(" boot/grub2/grub.cfg") &&
             QFileInfo::exists("/usr/lib/grub/i386-pc/normal.mod") &&
             !QStandardPaths::findExecutable("grub-mkimage").isEmpty());
        const auto grubModules=Media::isoGrubModules(path,names,imageEfiFiles);
        imageGrubNtfs=grubModules.contains("ntfs");
        imageGrubNoNtfs=!grubModules.isEmpty() && !imageGrubNtfs;
        if (imageHasEfi || names.contains(".efi")) {
            QStringList diagnostics;
            revokedLoaders=Media::Revocation::scan(path,names,false,&diagnostics,imageEfiFiles);
            for (const auto &entry : diagnostics) appendLog(entry);
            for (const auto &loader : revokedLoaders) appendLog(T("MSG_338")+" — "+loader);
        }
        imageLive=!popOs && (imageCasper || names.contains(" live/")) && names.contains(".squashfs");
        if (imageLive && imageCasper && imageHybrid) imageCasperLabel=Media::casperIsoLabel(path,names);
        if (names.contains("sources/boot.wim") &&
            (names.contains("sources/install.") || names.contains("sources/setup.exe"))) {
            imageIsWindows=true;
            imageLive=false;
            imageMode=Media::Windows;
            imageInfo=Media::windowsInfo(path);
            const QByteArray fallback=imageInfo.portableArch=="arm64"?"bootaa64.efi":
                imageInfo.portableArch=="x86"?"bootia32.efi":"bootx64.efi";
            const bool portableEfi=names.contains(" efi/boot/"+fallback) ||
                imageEfiFiles.contains(QString::fromLatin1("efi/boot/"+fallback));
            imagePortableBiosOnly=!portableEfi && imageHasBios && names.contains(" boot/etfsboot.com") &&
                names.contains(" boot/bcd");
            imageCanGo=(portableEfi || imagePortableBiosOnly) &&
                Media::portableAvailable(imageInfo.portableArch,imagePortableBiosOnly);
            imagePantherUnattend=names.contains("sources/$oem$/$$/panther/unattend.xml");
            QSignalBlocker blocker(imageOption);
            imageOption->setCurrentIndex(0);
        } else if (imageHasBios && (names.contains(" sstr/bcd") || names.contains(" boot/bcd"))) {
            imageWinPe=true;
            imageLive=false;
            imageMode=Media::Windows;
        } else {
            if (!imageHasEfi && !imageGrub && !imageLargeFile &&
                (names.contains("isolinux.cfg") || names.contains("syslinux.cfg") || names.contains("extlinux.conf")) &&
                (names.contains("isolinux.bin") || names.contains("boot.bin"))) {
                const int version=Media::isolinuxVersion(path,imageIsolinuxConfig,names);
                if (version || (!imageIsolinuxConfig.isEmpty() && !names.contains(".c32"))) {
                    imageSyslinux=version?version:4;
                    imageMode=Media::Isolinux;
                    return;
                }
            }
            if (imageHybrid && (popOs || (!imageHasEfi && !imageGrub) || (imageGrubNoNtfs && imageLargeFile)))
                imageMode=Media::Raw;
        }
    }

    void selectImage()
    {
        if (task!=Idle || choosingTarget) return;
        QScopedValueRollback<bool> lock(choosingTarget,true);
        if (QApplication::keyboardModifiers().testFlag(Qt::ControlModifier)) {
            if (!extraZip.isEmpty()) {
                extraZip.clear();
                statusMessage(t.locale.startsWith("ru")?"Дополнительный ZIP отключён":"Additional ZIP removed");
                return;
            }
            extraZip=QFileDialog::getOpenFileName(this,T("MSG_309"),{},"ZIP (*.zip *.ZIP)");
            if (!extraZip.isEmpty()) statusMessage("ZIP · "+extraZip);
            return;
        }
        auto path=downloadMode ? Download::choose(this,t) : QFileDialog::getOpenFileName(this,T("MSG_280"));
        if (path.isEmpty()) {
            if (input.isEmpty()) {
                selectBtn->setToolTip(T("MSG_173"));
                statusMessage(T("MSG_086"));
            }
            return;
        }
        openImage(path);
    }

    void openImage(const QString &path)
    {
        if (!input.isEmpty() && input!=path) extraZip.clear();
        detect(path);
        lastModeData=-1;
        {
            QSignalBlocker blocker(mode);
            mode->setCurrentIndex(mode->findData(ImageEntry));
            setBootOptions();
        }
        statusMessage(T("MSG_205").replace("%s",path));
        options();
    }

    QString droppedImage(const QMimeData *data) const
    {
        if (task!=Idle || choosingTarget || !data->hasUrls()) return {};
        const auto url=data->urls().value(0);
        if (!url.isLocalFile() || !url.host().isEmpty()) return {};
        QFileInfo file(url.toLocalFile());
        if (!file.isAbsolute() || !file.isFile() || !file.isReadable() || !file.size()) return {};
        return file.filePath();
    }

    void dragEnterEvent(QDragEnterEvent *event) override
    {
        if (event->possibleActions().testFlag(Qt::CopyAction) && !droppedImage(event->mimeData()).isEmpty()) {
            event->setDropAction(Qt::CopyAction);
            event->accept();
        }
    }

    void dropEvent(QDropEvent *event) override
    {
        const auto path=droppedImage(event->mimeData());
        if (path.isEmpty() || !event->possibleActions().testFlag(Qt::CopyAction)) return;
        QScopedValueRollback<bool> lock(choosingTarget,true);
        event->setDropAction(Qt::CopyAction);
        event->accept();
        openImage(path);
    }

    void hashImage()
    {
        if (input.isEmpty()) { message(T("MSG_173")); return; }
        state(Hash,T("MSG_271").replace("%s",input));
        const bool extra=QSettings().value("extra_hashes",true).toBool();
        job.setFuture(QtConcurrent::run([this,path=input,extra] {
            return hashes(path,extra,[this](int pc) {
                QMetaObject::invokeMethod(this,[this,pc] {
                    if (task==Hash && !Media::cancelled) bar->setValue(pc);
                },Qt::QueuedConnection);
            });
        }));
    }

    void showAbout()
    {
        QDialog dlg(this);
        dlg.setWindowTitle(T("IDD_ABOUTBOX"));
        dlg.setWindowIcon(QIcon(":/rufus.ico"));
        auto layout=new QVBoxLayout(&dlg);
        layout->setContentsMargins(18,16,18,14);
        layout->setSpacing(10);
        auto top=new QHBoxLayout;
        top->setSpacing(14);
        auto icon=new QLabel;
        icon->setPixmap(QIcon(":/rufus.ico").pixmap(48,48));
        top->addWidget(icon,0,Qt::AlignTop);
        auto text=new QLabel(
            QString("<b>Fuscus %1</b><br>").arg(Media::version)+
            "Linux port by B1ackOS &lt;support@b1ack.net&gt;<br>"
            "Based on Rufus by Pete Batard and contributors.<br>"
            "License: GNU GPL v3 or later.<br>"
            "<a href='https://b1ack.net'>https://b1ack.net</a>");
        text->setTextFormat(Qt::RichText);
        text->setOpenExternalLinks(true);
        text->setTextInteractionFlags(Qt::TextBrowserInteraction);
        text->setWordWrap(true);
        top->addWidget(text,1);
        layout->addLayout(top);
        auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok,&dlg);
        buttons->button(QDialogButtonBox::Ok)->setText(T("IDOK"));
        connect(buttons,&QDialogButtonBox::accepted,&dlg,&QDialog::accept);
        layout->addWidget(buttons);
        dlg.setMinimumWidth(420);
        dlg.adjustSize();
        dlg.exec();
    }

    void showSettings()
    {
        QDialog dlg(this);
        dlg.setWindowTitle(T("MSG_301"));
        dlg.setWindowIcon(QIcon(":/rufus.ico"));
        auto layout=new QVBoxLayout(&dlg);
        layout->setContentsMargins(16,14,16,12);
        layout->setSpacing(10);
        auto persistent=new QCheckBox(T("MSG_336"));
        persistent->setChecked(QSettings().value("persistent_log",false).toBool());
        layout->addWidget(persistent);
        auto expert=new QCheckBox(T("MSG_347"));
        expert->setChecked(QSettings().value("expert_mode",false).toBool());
        layout->addWidget(expert);
        auto updateDbx=new QPushButton(tr("Update reference UEFI DBX"));
        layout->addWidget(updateDbx);
        connect(updateDbx,&QPushButton::clicked,&dlg,[&] {
            QScopedValueRollback<bool> lock(choosingTarget,true);
            updateDbx->setEnabled(false);
            const auto result=Download::refreshReferenceDbx(&dlg,t);
            appendLog("UEFI DBX — "+result);
            QMessageBox::information(&dlg,"UEFI DBX",result);
            updateDbx->setEnabled(true);
            if (!input.isEmpty()) {
                detect(input);
                options();
            }
        });
        auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel,&dlg);
        buttons->button(QDialogButtonBox::Ok)->setText(T("IDOK"));
        buttons->button(QDialogButtonBox::Cancel)->setText(T("MSG_007"));
        connect(buttons,&QDialogButtonBox::accepted,&dlg,&QDialog::accept);
        connect(buttons,&QDialogButtonBox::rejected,&dlg,&QDialog::reject);
        layout->addWidget(buttons);
        dlg.setMinimumWidth(340);
        dlg.adjustSize();
        if (dlg.exec()==QDialog::Accepted) {
            QSettings().setValue("persistent_log",persistent->isChecked());
            QSettings().setValue("expert_mode",expert->isChecked());
            expertMode=expert->isChecked();

        }
    }

    void showText(QString title,QString text)
    {
        QDialog dialog(this);
        dialog.setWindowTitle(title);
        dialog.setWindowIcon(QIcon(":/rufus.ico"));
        auto layout=new QVBoxLayout(&dialog);
        auto output=new QPlainTextEdit(text);
        output->setReadOnly(true);
        layout->addWidget(output);
        auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok,&dialog);
        buttons->button(QDialogButtonBox::Ok)->setText(T("IDOK"));
        connect(buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
        layout->addWidget(buttons);
        dialog.resize(610,300);
        dialog.exec();
    }

    static QStringList mediaSettings(const QString &desktop)
    {
        const auto names=desktop.toUpper().split(':');
        if (names.contains("KDE")) return QFileInfo("/usr/bin/kcmshell6").isExecutable()?
            QStringList{"/usr/bin/kcmshell6","kcm_device_automounter"}:
            QStringList{"/usr/bin/kcmshell5","kcm_device_automounter"};
        if (names.contains("GNOME")) return {"/usr/bin/gnome-control-center","applications"};
        if (names.contains("XFCE")) return {"/usr/bin/thunar-volman-settings"};
        if (names.contains("X-CINNAMON") || names.contains("CINNAMON"))
            return {"/usr/bin/cinnamon-settings","removable-media"};
        return {};
    }

    // Some Wayland keymaps provide no Latin fallback for shortcut matching.
    static void addRussianKeys(QShortcut *shortcut)
    {
        const QString latin="QWERTYUIOPASDFGHJKLZXCVBNM,.";
        const QString russian="ЙЦУКЕНГШЩЗФЫВАПРОЛДЯЧСМИТЬБЮ";
        auto keys=shortcut->keys();
        for (const auto &sequence : shortcut->keys()) {
            const auto key=sequence[0];
            const int index=latin.indexOf(QChar(ushort(key.key())));
            if (index>=0) keys.append(QKeySequence(QKeyCombination(key.keyboardModifiers(),Qt::Key(russian[index].unicode()))));
        }
        shortcut->setKeys(keys);
    }

    void showLog()
    {
        QDialog dialog(this);
        dialog.setWindowTitle(T("IDD_LOG"));
        dialog.setWindowIcon(QIcon(":/rufus.ico"));
        auto layout=new QVBoxLayout(&dialog);
        auto output=new QPlainTextEdit(log.join("\n"));
        output->setReadOnly(true);
        layout->addWidget(output);
        auto row=new QHBoxLayout;
        auto clear=new QPushButton(T("IDC_LOG_CLEAR"));
        auto save=new QPushButton(T("IDC_LOG_SAVE"));
        auto close=new QPushButton(T("IDCANCEL"));
        connect(clear,&QPushButton::clicked,this,[this,output] {
            log.clear();
            output->clear();
        });
        connect(save,&QPushButton::clicked,this,[this,output] {
            auto path=QFileDialog::getSaveFileName(this,T("IDC_LOG_SAVE"),"fuscus.log","Log (*.log)");
            if (path.isEmpty()) return;
            QFile file(path);
            if (file.open(QIODevice::WriteOnly|QIODevice::Text)) {
                QTextStream out(&file);
                out<<output->toPlainText()<<"\n";
            }
        });
        connect(close,&QPushButton::clicked,&dialog,&QDialog::accept);
        row->addWidget(clear);
        row->addWidget(save);
        row->addStretch();
        row->addWidget(close);
        layout->addLayout(row);
        QScopedValueRollback<QPlainTextEdit*> visible(logOutput,output);
        addRussianKeys(new QShortcut(QKeySequence("Ctrl+L"),&dialog,[&dialog] { dialog.accept(); }));
        addRussianKeys(new QShortcut(QKeySequence("Ctrl+A"),&dialog,[output] { output->selectAll(); }));
        dialog.resize(650,380);
        dialog.exec();
    }

    void closeEvent(QCloseEvent *event) override
    {
        if (task!=Idle || choosingTarget) { event->ignore(); return; }
        if (QSettings().value("persistent_log",false).toBool() && !log.isEmpty()) {
            QString dir=QStandardPaths::writableLocation(QStandardPaths::AppDataLocation);
            QDir().mkpath(dir);
            QFile file(dir+"/fuscus.log");
            if (file.open(QIODevice::Append|QIODevice::Text)) {
                QTextStream out(&file);
                out<<log.join("\n")<<"\n";
            }
        }
        event->accept();
    }

    void state(Task next,QString text)
    {
        if (task==Idle && next!=Idle) operationTime.start();
        transferTime.invalidate();
        transferBytes=0;
        task=next;
        taskbar.set(-1);
        bool busy=next!=Idle;
        form->setEnabled(!busy);
        langBtn->setEnabled(!busy);
        aboutBtn->setEnabled(!busy);
        settingsBtn->setEnabled(!busy);
        logBtn->setEnabled(true);
        start->setEnabled(false);
        quit->setEnabled(true);
        quit->setText(T(busy?"MSG_007":"IDCANCEL").toUpper());
        if (busy) {
            bool percent=next==Write || next==Backup || next==Hash;
            bar->setRange(0,percent?100:0);
            bar->setValue(0);
        } else {
            bar->setRange(0,100);
        }
        if (!busy) {
            source.close();
            Media::cancelled=false;
            delete temp;
            temp=nullptr;
            session=false;
            sessionError.clear();
            options();
        }
        message(text);
    }

    bool ensureWriter()
    {
        if (!qEnvironmentVariableIsEmpty("FUSCUS_APPDIR")) {
            // FUSE AppImage mounts are normally inaccessible to pkexec's root process.
            if (!helper.isValid()) { state(Idle,helper.errorString()); return false; }
            writerPath=helper.filePath("writer");
            if (!QFile::exists(writerPath) && !QFile::copy(qEnvironmentVariable("FUSCUS_APPDIR")+
                "/usr/lib/fuscus/writer",writerPath)) { state(Idle,T("MSG_065")); return false; }
        }
        return true;
    }

    bool fileOnSelectedDisk(const QString &path) const
    {
        struct stat target{}, file{};
        const auto device=QFile::encodeName(selectedPath);
        if (stat(device.constData(),&target) || !S_ISBLK(target.st_mode)) return false;
        const auto candidate=QFileInfo(path).exists()?path:QFileInfo(path).absolutePath();
        if (stat(QFile::encodeName(candidate).constData(),&file)) return false;
        auto sys=[](dev_t dev) {
            return QFileInfo("/sys/dev/block/"+QString::number(major(dev))+":"+
                QString::number(minor(dev))).canonicalFilePath();
        };
        const auto disk=sys(target.st_rdev);
        QStringList pending={sys(file.st_dev)};
        QSet<QString> seen;
        while (!pending.isEmpty() && seen.size()<256) {
            const auto volume=pending.takeLast();
            if (volume.isEmpty() || seen.contains(volume)) continue;
            if (!disk.isEmpty() && (volume==disk || volume.startsWith(disk+"/"))) return true;
            seen.insert(volume);
            QDir components(volume+"/slaves");
            for (const auto &name : components.entryList(QDir::Dirs|QDir::NoDotAndDotDot))
                pending.append(QFileInfo(components.filePath(name)).canonicalFilePath());
        }
        return false;
    }

    void saveOpticalImage()
    {
        if (task!=Idle || choosingTarget) return;
        QScopedValueRollback<bool> lock(choosingTarget,true);
        QStringList optical;
        for (const auto &name : QDir("/sys/class/block").entryList({"sr*"},QDir::Dirs)) {
            if (QRegularExpression("^sr[0-9]+$").match(name).hasMatch() &&
                QFileInfo::exists("/dev/"+name)) optical<<"/dev/"+name;
        }
        if (optical.isEmpty()) { message(tr("No optical drive found.")); return; }
        bool accepted=false;
        const auto device=optical.size()==1?optical.first():QInputDialog::getItem(this,
            tr("Save optical disc"),tr("Optical drive"),optical,0,false,&accepted);
        if (device.isEmpty() || (!accepted && optical.size()>1)) return;
        auto target=QFileDialog::getSaveFileName(this,tr("Save optical disc"),{},"ISO (*.iso)");
        if (target.isEmpty()) return;
        if (!target.endsWith(".iso",Qt::CaseInsensitive)) target+=".iso";
        if (QFileInfo::exists(target) || fileOnSelectedDisk(target)) {
            message(T("MSG_065"));
            return;
        }
        backupPath=target;
        state(Convert,T("MSG_095"));
        job.setFuture(QtConcurrent::run([this,device,target]() -> QString {
            try {
                const auto path=QFile::encodeName(device);
                QFile sourceImage;
                const int fd=::open(path.constData(),O_RDONLY|O_NOFOLLOW|O_CLOEXEC|O_NONBLOCK);
                Media::require(fd>=0,"MSG_064");
                if (!sourceImage.open(fd,QIODevice::ReadOnly,QFileDevice::AutoCloseHandle)) {
                    ::close(fd);
                    throw QString("MSG_064");
                }
                struct stat properties{};
                quint64 size=0;
                Media::require(!fstat(fd,&properties) && S_ISBLK(properties.st_mode) &&
                    major(properties.st_rdev)==11 && !ioctl(fd,BLKGETSIZE64,&size) &&
                    size && size%2048==0 && size<=64ULL*1024*Media::MiB,"MSG_081");
                QTemporaryFile output(QFileInfo(target).absolutePath()+"/.fuscus-optical-XXXXXX");
                Media::require(output.open(),"MSG_065");
                int last=-1;
                for (quint64 done=0;done<size;) {
                    Media::require(!Media::cancelled,"MSG_211");
                    const auto count=qMin<quint64>(size-done,Media::MiB);
                    const auto block=sourceImage.read(count);
                    Media::require(quint64(block.size())==count,"MSG_064");
                    Media::require(output.write(block)==block.size(),"MSG_065");
                    done+=count;
                    const int percent=int(done*100/size);
                    if (last!=percent) {
                        last=percent;
                        QMetaObject::invokeMethod(this,[this,percent,size] {
                            if (task!=Convert || Media::cancelled) return;
                            transferBytes=size;
                            transferProgress(percent);
                        },Qt::QueuedConnection);
                    }
                }
                Media::require(output.flush(),"MSG_065");
                output.close();
                Media::require(Download::validImage(output.fileName(),false),"MSG_081");
                Media::require(!Media::cancelled,"MSG_211");
                Media::require(output.rename(target),"MSG_065");
                output.setAutoRemove(false);
                return {};
            } catch (const QString &error) { return error; }
        }));
    }

    QString selectedSurfaceProfile() const
    {
        const auto prefix=QSettings().value("detect_fake_drives",true).toBool()?
            QString():QStringLiteral("~");
        return prefix+passes->currentData().toString();
    }

    QStringList writerCommand() const
    {
        QStringList args={"--disable-internal-agent",writerPath};
        if (QSettings().value("advisory_lock",false).toBool()) args<<"--flock";
        return args;
    }

    QString selectedIdentity() const
    {
        char identity[64];
        diskIdentity(&selected,identity);
        return QString::fromLatin1(identity);
    }

    bool launchDirect(const QString &path,bool backup=false)
    {
        if (fileOnSelectedDisk(path)) {
            message(tr("The image file is on the selected USB device."));
            return false;
        }
        if (!ensureWriter()) return false;
        source.setFileName(path);
        if (!source.open(backup ? QIODevice::ReadWrite|QIODevice::NewOnly : QIODevice::ReadOnly)) {
            state(Idle,source.errorString()); return false;
        }
        struct stat st{};
        if (fstat(source.handle(),&st) || !S_ISREG(st.st_mode) ||
            (!backup && (st.st_size<=0 || u64(st.st_size)>selected.size))) {
            state(Idle,T("MSG_089")); return false;
        }
        if (!openProgress()) { state(Idle,T("MSG_214")); return false; }
        int out=progressWriteFd;
        progressWriteFd=-1;
        int in=source.handle();
        writer.setChildProcessModifier([in,out] {
            if (dup2(out,STDOUT_FILENO)<0) _exit(125);
            if (dup2(in,STDIN_FILENO)<0) _exit(125);
        });
        session=false;
        directIso=false;
        state(backup?Backup:Write, backup?T("MSG_095"):
            T("MSG_261").replace("%s",QFileInfo(path).fileName()));
        bar->setValue(0);
        bar->setFormat("%p%");
        // Direct transfers report two equal passes, copying and verification.
        transferBytes=2*(backup?qint64(selected.size):st.st_size);
        QStringList writerArgs=writerCommand()+QStringList{
            QString::fromLatin1(selected.path+5),selectedIdentity(),QString::number(st.st_size),
            backup?"backup":test->isChecked()?"check":"write"};
        if (!backup && test->isChecked())
            writerArgs<<selectedSurfaceProfile();
        writer.start("/usr/bin/pkexec",writerArgs);
        ::close(out);
        return true;
    }

    void startSession()
    {
        if (!ensureWriter()) return;
        if (!openProgress()) { state(Idle,T("MSG_214")); return; }
        int out=progressWriteFd;
        progressWriteFd=-1;
        writer.setChildProcessModifier([out] {
            if (dup2(out,STDOUT_FILENO)<0) _exit(125);
        });
        session=true;
        directIso=false;
        state(Auth,T("MSG_225"));
        writer.start("/usr/bin/pkexec",writerCommand()+QStringList{
            QString::fromLatin1(selected.path+5),selectedIdentity(),QString::number(selected.size),
            "session",Media::maintenance(currentPlan.mode)?QStringLiteral("-"):(currentPlan.mode==Media::Persistent && !currentPlan.extractedPersistence())?currentPlan.input:
                (currentPlan.mode==Media::Portable || currentPlan.mode==Media::Isolinux)?
                    temp->path():temp->filePath("disk.img")});
        ::close(out);
    }

    bool directIso=false;
    QByteArray directGrub, directLiveReply;

    static bool prepareBeforeAuthorization(const Media::Plan &plan)
    {
        return Media::isFfu(plan) || plan.stageDisk || plan.fs=="ReFS";
    }

    void onIsoMounted(const QString &root)
    {
        if (!directIso || task!=Auth || Media::cancelled) {
            writeSessionCommand("cancel");
            return;
        }
        directGrub.clear();
        directLiveReply.clear();
        state(Prepare,T("MSG_348").replace("%s",compactImageName()));
        transferBytes=QFileInfo(currentPlan.input).size();
        job.setFuture(QtConcurrent::run([this,plan=currentPlan,root,dir=temp->path()]() -> QString {
            try {
                auto progress=[this](int percent) {
                    QMetaObject::invokeMethod(this,[this,percent] {
                        if (task!=Prepare || !directIso || Media::cancelled) return;
                        transferProgress(percent);
                    },Qt::QueuedConnection);
                };
                if (plan.sector==4096 && (plan.fs=="NTFS" || plan.fs=="exFAT")) {
                    const auto esp=QFileInfo(root).absolutePath()+"/esp";
                    Media::require(QFileInfo(esp).isDir(),"UEFI:NTFS");
                    Media::run("mcopy",{"-s","-i",plan.assets+"/uefi/uefi-ntfs.img","::/EFI",esp});
                    Media::require(!Media::find(esp,"EFI/BOOT").isEmpty(),"UEFI:NTFS");
                }
                if (plan.extractedPersistence()) {
                    auto live=plan;
                    Media::populateLive(live,root,plan.label,progress,dir);
                    directLiveReply="live "+QByteArray::number(live.casper?(live.casperLabel=="writable"?2:1):0);
                    return {};
                }
                Media::populate(plan,root,plan.label,plan.mode==Media::Isolinux && plan.isoSyslinux<0,progress,dir);
                if (!plan.gpt && (plan.sector==512 || plan.requireGrub) && plan.mode==Media::Uefi) {
                    const auto prefix=Media::isoGrubPrefix(root);
                    Media::require(!plan.requireGrub || !prefix.isEmpty(),"GRUB");
                    if (!prefix.isEmpty()) {
                        const qint64 units=qMax(plan.cluster/512,1);
                        const qint64 gap=plan.oldBios && plan.fs!="NTFS" ?
                            2*((63+units-1)/units)*units*512 : Media::MiB;
                        directGrub=Media::grubCore(plan,dir,prefix,gap>=Media::MiB);
                        Media::require(directGrub.size()<=gap-512,"SBR");
                    }
                }
                return {};
            } catch (const QString &error) {
                return error;
            }
        }));
    }

    void onWriterReady()
    {
        if (task!=Auth || Media::cancelled) return;
        const auto &plan=currentPlan;
        if (Media::maintenance(plan.mode)) {
            directIso=true;
            state(Write,actionName(plan.mode));
            writeSessionCommand(plan.mode==Media::Zero?"zero":plan.mode==Media::FastZero?"zero-fast":
                plan.mode==Media::ToggleEsp?"toggle-esp":"reset-usb");
            return;
        }
        if (prepareBeforeAuthorization(plan)) {
            writeStagedImage();
            return;
        }
        if (plan.mode==Media::Persistent && !plan.extractedPersistence()) {
            directIso=true;
            state(Write,T("MSG_261").replace("%s",compactImageName()));
            const auto patches=Media::persistencePatches(plan);
            const QByteArray surface=plan.surfaceProfile.isEmpty()?QByteArray("-"):plan.surfaceProfile.toLatin1();
            writer.write("persist "+QByteArray::number(plan.persistence)+" "+
                QByteArray::number(plan.casper?(plan.casperLabel=="writable"?2:1):0)+" "+QByteArray::number(patches.size())+
                " "+surface+"\n");
            for (const auto &patch : patches) {
                writer.write(QByteArray::number(patch.first)+" "+
                    QByteArray::number(patch.second.size())+"\n");
                writer.write(patch.second);
            }
            writer.closeWriteChannel();
            return;
        }
        if (plan.mode==Media::Portable) {
            directIso=true;
            state(Write,T("MSG_261").replace("%s","Windows To Go"));
            setIndeterminate();
            writeSessionCommand("portable "+(plan.surfaceProfile.isEmpty()?
                QByteArray("-"):plan.surfaceProfile.toLatin1())+" "+plan.portableToken.toLatin1()+
                (plan.portableBiosOnly?" bios ":plan.gpt?" gpt ":" mbr ")+plan.arch.toLatin1());
            return;
        }
        const bool windows=plan.mode==Media::Windows;
        const bool ntfs=plan.fs=="NTFS";
        const bool isolinux=plan.mode==Media::Isolinux;
        const bool exfat=plan.fs=="exFAT";
        directIso=!plan.directTools().isEmpty();
        if (directIso) {
            const bool systemSyslinux=isolinux && plan.isoSyslinux<0;
            if (isolinux && !systemSyslinux) {
                const auto appDir=qEnvironmentVariable("FUSCUS_APPDIR");
                const auto installer=plan.assets==QDir::currentPath()+"/res" ?
                    QDir::currentPath()+"/fuscus-syslinux" :
                    appDir.isEmpty()?"/usr/lib/fuscus/fuscus-syslinux":appDir+"/tools/fuscus-syslinux";
                const auto base=plan.assets+"/syslinux/ldlinux_v"+QString::number(plan.isoSyslinux);
                if (!QFileInfo(installer).isExecutable() ||
                    !QFile::link(installer,temp->filePath("syslinux")) ||
                    !QFile::link(base+".sys",temp->filePath("ldlinux.sys")) ||
                    !QFile::link(base+".bss",temp->filePath("ldlinux.bss"))) {
                    cancelSession("MSG_076");
                    return;
                }
            }
            const bool esp=exfat || (ntfs && (plan.gpt || !windows || plan.dualWindows));
            const bool legacy=plan.oldBios && !plan.gpt && !esp;
            const unsigned flags=(windows?1:0)|(esp?2:0)|(!plan.quick?4:0)|(legacy?8:0)|(isolinux?16:0)|(systemSyslinux?32:0)|
                (plan.sector==4096 && !plan.gpt && plan.mode==Media::Uefi && plan.requireGrub?64:0)|(plan.rufusMbr?128:0)|(plan.largeFat?256:0)|
                (plan.ntfsCompress?512:0)|(plan.ntfsIndex?1024:0);
            QByteArray loader;
            if (esp && plan.sector==512) {
                QFile file(plan.assets+"/uefi/uefi-ntfs.img");
                if (!file.open(QIODevice::ReadOnly) || file.size()!=Media::MiB ||
                    (loader=file.read(Media::MiB)).size()!=Media::MiB) {
                    cancelSession("MSG_076");
                    return;
                }
            }
            message(T("MSG_217").replace("%s",compactImageName()));
            QString label=plan.label.trimmed().toUpper();
            label.replace(QRegularExpression("[^A-Z0-9 _-]"),"_");
            label=label.left(11).trimmed();
            currentPlan.label=label.isEmpty()?QStringLiteral("FUSCUS"):label;
            const QByteArray profile=plan.surfaceProfile.isEmpty()?QByteArray("-"):plan.surfaceProfile.toLatin1();
            if (plan.extractedPersistence()) writer.write("live "+QByteArray::number(plan.persistence)+" ");
            writer.write(QByteArray(plan.gpt?"iso gpt ":"iso mbr ")+(ntfs?"ntfs ":exfat?"exft ":plan.fs=="FAT16"?"fat ":"fat2 ")+
                QByteArray::number(plan.cluster)+" "+QByteArray::number(flags)+" "+
                profile+" "+plan.label.toLatin1()+"\n");
            if (!loader.isEmpty()) writer.write(loader);
            return;
        }
        if (plan.mode==Media::Uefi || windows || isolinux || plan.extractedPersistence()) {
            cancelSession("MSG_052");
            return;
        }
        state(Prepare,T("MSG_217").replace("%s",mode->currentText()));
        job.setFuture(QtConcurrent::run(Media::prepare,currentPlan,temp->path()));
    }

    void writeSessionCommand(const QByteArray &command)
    {
        if (!session || writer.state()==QProcess::NotRunning) return;
        writer.write(command+"\n");
        writer.closeWriteChannel();
    }

    void cancelSession(QString errorKey=QString())
    {
        if (!errorKey.isEmpty()) sessionError=errorKey;
        if (session && writer.state()!=QProcess::NotRunning) {
            writeSessionCommand("cancel");
            return;
        }
        QString text=!errorKey.isEmpty()?T(errorKey):T("MSG_211");
        state(Idle,text);
        bar->setFormat(text);
    }

    // BootCheck in src/rufus.c. Only cache files matching the original
    // DISKCOPY_HASH or the Grub4DOS entry in src/db.h.
    QString bootFile(Media::Mode m)
    {
        bool dos=m==Media::MsDos;
        QString name=dos?"diskcopy.dll":"grldr";
        QString url=dos?"https://msdl.microsoft.com/download/symbols/diskcopy.dll/54505118173000/diskcopy.dll":
            "https://rufus.ie/files/grub4dos-0.4.6a/grldr";
        QString expected=dos?Media::diskcopyHash:Media::grldrHash;
        QString cache=QStandardPaths::writableLocation(QStandardPaths::CacheLocation)+"/"+name;
        auto valid=[&](const QString &path) {
            QFileInfo file(path);
            return file.isFile() && file.size()==(dos?0x16ee00:322965) && digest(path)==expected;
        };
        if (valid(cache)) return cache;
        auto answer=QMessageBox::question(this,T("MSG_115"),T("MSG_103").replace("%s",name)+"\n"+url,
            QMessageBox::Yes|QMessageBox::No|QMessageBox::Cancel,QMessageBox::Cancel);
        if (answer==QMessageBox::Cancel) return {};
        if (answer==QMessageBox::No) {
            auto file=QFileDialog::getOpenFileName(this,name,{},name+" ("+name+")");
            if (file.isEmpty() || valid(file)) return file;
            message(T("MSG_172"));
            return {};
        }
        QTemporaryFile tmp(cache+".XXXXXX");
        if (!tmp.open()) { message(tmp.errorString()); return {}; }
        tmp.close();
        QProgressDialog progress(T("MSG_085").replace("%s",name),T("MSG_007"),0,0,this);
        progress.setWindowModality(Qt::WindowModal);
        progress.setMinimumDuration(0);
        QProcess download;
        QStringList args={"-q","-fsSL","--proto","=https","--max-time","60","--max-filesize","2000000",
            "--output",tmp.fileName()};
        if (dos) args<<"-A"<<"Microsoft-Symbol-Server/10.0.22621.755";
        download.start(Download::curlPath(),args<<url);
        while (download.state()!=QProcess::NotRunning && !download.waitForFinished(100)) {
            progress.show();
            QApplication::processEvents();
            if (progress.wasCanceled()) { download.kill(); download.waitForFinished(); return {}; }
        }
        if (download.exitStatus()!=QProcess::NormalExit || download.exitCode()!=0 || !valid(tmp.fileName())) {
            message(T("MSG_194").replace("%s",name));
            return {};
        }
        if (QFileInfo::exists(cache) && !QFile::remove(cache)) { message(T("MSG_065")); return {}; }
        if (!tmp.rename(cache)) { message(tmp.errorString()); return {}; }
        tmp.setAutoRemove(false);
        return cache;
    }

    Media::Plan selectedPlan() const
    {
        Media::Plan p;
        p.mode=effectiveMode();
        p.size=selected.size;
        p.sector=selected.sector;
        if (mode->currentData().toInt()==ImageEntry) {
            p.isoLabel=imageLabel;
            p.efiFiles=imageEfiFiles;
            p.iso9660=imageIso9660;
            p.requireGrub=imageGrub;
            p.isoSyslinux=imageSyslinux;
            p.isolinuxConfig=imageIsolinuxConfig;
        }
        p.winPe=imageWinPe && p.mode==Media::Windows;
        if (p.mode==Media::Persistent) {
            p.persistence=liveMiB*Media::MiB;
            p.extractLive=extractLiveImage();
            p.casper=imageCasper;
            p.casperLabel=imageCasperLabel;
        }
        p.gpt=scheme->currentData().toInt()==1;
        p.joliet=QSettings().value("iso_joliet",true).toBool();
        p.rockRidge=QSettings().value("iso_rock_ridge",true).toBool();
        p.preserveIsoTimes=QSettings().value("iso_preserve_times",false).toBool();
        p.dualWindows=p.mode==Media::Windows && !p.gpt && dualWindows && imageHasBios && imageHasEfi;
        p.superFloppy=scheme->currentData().toInt()==2;
        p.fs=fs->currentData().toString();
        p.label=label->text().trimmed();
        p.autorun=extended->isEnabled() && extended->isChecked();
        p.oldBios=oldBios->isEnabled() && oldBios->isChecked();
        p.uefiValidation=uefiValidation->isEnabled() && uefiValidation->isChecked();
        p.cluster=cluster->currentData().toInt();
        p.quick=quick->isChecked();
        p.rufusMbr=p.mode==Media::Windows && !p.gpt && QSettings().value("rufus_mbr",false).toBool();
        p.ntfsCompress=QSettings().value("ntfs_compress",false).toBool();
        p.ntfsIndex=QSettings().value("ntfs_index",false).toBool();
        p.largeFat=p.fs=="FAT32" && (p.size>32LL*1024*Media::MiB || QSettings().value("large_fat",false).toBool());
        p.stageDisk=QSettings().value("stage_disk",false).toBool() &&
            (p.mode==Media::Format || p.mode==Media::Windows || p.mode==Media::Uefi ||
             p.mode==Media::Shell || p.mode==Media::UefiNtfs);
        if (test->isEnabled() && test->isChecked()) p.surfaceProfile=selectedSurfaceProfile();
        return p;
    }

    void begin()
    {
        if (task!=Idle || choosingTarget) return;
        // A hotplug event during a modal dialog must never retarget the operation.
        QScopedValueRollback<bool> lock(choosingTarget,true);
        int index=devices->currentIndex();
        if (index<0 || index>=disks.size()) { message(T("MSG_061")); return; }
        selected=disks.at(index);
        selectedPath=selected.path;
        if (!start->isEnabled()) return;
        Media::Plan p=selectedPlan();
        if (Media::maintenance(p.mode)) {
            QMessageBox box(QMessageBox::Warning,"Fuscus",actionName(p.mode),
                QMessageBox::Ok|QMessageBox::Cancel,this);
            box.setTextFormat(Qt::PlainText);
            box.setInformativeText(T("MSG_003").replace("%s",devices->currentText())+"\n"+selectedPath);
            box.setDefaultButton(QMessageBox::Cancel);
            if (box.exec()!=QMessageBox::Ok) return;
            currentPlan=p;
            mode->setCurrentIndex(1);
            setBootOptions();
            startSession();
            return;
        }
        if (Media::needsImage(p.mode)) p.input=input;
        if (p.mode==Media::MsDos || p.mode==Media::Grub4Dos) {
            p.input=bootFile(p.mode);
            if (p.input.isEmpty()) return;
        } else if (p.mode==Media::Syslinux6) {
            p.input=qEnvironmentVariable("FUSCUS_APPDIR")+"/usr/lib/syslinux/modules/bios/ldlinux.c32";
            if (!QFileInfo::exists(p.input))
                p.input=QFileDialog::getOpenFileName(this,"ldlinux.c32",{},"ldlinux.c32 (ldlinux.c32)");
            if (p.input.isEmpty()) return;
        }
        if (!qEnvironmentVariableIsEmpty("FUSCUS_APPDIR"))
            p.assets=qEnvironmentVariable("FUSCUS_APPDIR")+"/usr/share/fuscus";
        if (Media::needsImage(p.mode) && input.isEmpty()) {
            message(T("MSG_173")); return;
        }
        if (!p.input.isEmpty() && fileOnSelectedDisk(p.input)) {
            message(tr("The image file is on the selected USB device."));
            return;
        }
        if (p.mode!=Media::Raw && p.mode!=Media::Compressed &&
            selected.sector!=512 && !(selected.sector==4096 && Media::native4k(p.mode))) {
            message(T("MSG_052")); return;
        }
        if (p.sector==4096 && !p.gpt && (Media::bios4k(p.mode) ||
            (p.mode==Media::Uefi && p.requireGrub))) {
            if (QMessageBox::warning(this,T("MSG_197"),T("MSG_196").replace("%d","4096"),
                QMessageBox::Ok|QMessageBox::Cancel,QMessageBox::Cancel)!=QMessageBox::Ok) return;
        }
        if (p.fs=="ReFS") {
            if (!Media::portableAvailable("amd64")) { message("ReFS: QEMU / OVMF"); return; }
            if (!QRegularExpression("^[a-zA-Z0-9 _-]{1,32}$").match(p.label).hasMatch()) {
                message("ReFS: A-Z, a-z, 0-9, _ - (1–32)"); return;
            }
            p.input=QFileDialog::getOpenFileName(this,tr("ReFS — trusted x64 WinPE ISO"),{},"ISO (*.iso *.ISO)");
            if (p.input.isEmpty()) return;
            if (fileOnSelectedDisk(p.input)) { message(tr("The image file is on the selected USB device.")); return; }
        }
        if (Media::isFfu(p)) {
            p.quick=false;
            if (p.sector!=512 && p.sector!=4096) { message(T("MSG_052")); return; }
            const auto info=Media::inspectFfu(p.input);
            if (!info.stores) { message(T("MSG_081")); return; }
            if (info.stores>1) {
                bool accepted=false;
                p.ffuStore=QInputDialog::getInt(this,"FFU",tr("Store to restore"),1,1,info.stores,1,&accepted)-1;
                if (!accepted) return;
            }
            if (info.partialMask & (quint32(1)<<p.ffuStore)) {
                p.ffuBase=QFileDialog::getOpenFileName(this,tr("Partial FFU — original raw disk image"),
                    {},tr("Raw disk images (*.img *.raw *.bin);;All files (*)"));
                if (p.ffuBase.isEmpty()) return;
                if (fileOnSelectedDisk(p.ffuBase)) {
                    message(tr("The base image is on the selected USB device."));
                    return;
                }
                if (!QFileInfo(p.ffuBase).isFile() || QFileInfo(p.ffuBase).size()!=p.size) {
                    message(tr("The raw base image must be exactly as large as the target drive."));
                    return;
                }
            }
            if (info.stores==1 && !info.partialMask && !info.unsignedCatalog &&
                Media::portableAvailable("amd64")) {
                QMessageBox method(QMessageBox::Question,"FFU",
                    tr("Use WinPE DISM to apply an optimized GPT image? This requires a trusted x64 "
                       "Windows ISO (1903 or later) and temporary space for two FFU copies and the target. "
                       "Choose No to keep the original partition sizes."),
                    QMessageBox::Yes|QMessageBox::No|QMessageBox::Cancel,this);
                method.setDefaultButton(QMessageBox::No);
                const auto choice=method.exec();
                if (choice==QMessageBox::Yes) {
                    p.ffuPe=QFileDialog::getOpenFileName(this,tr("Trusted x64 WinPE ISO"),{}, "ISO (*.iso *.ISO)");
                    if (p.ffuPe.isEmpty()) return;
                    if (fileOnSelectedDisk(p.ffuPe)) {
                        message(tr("The WinPE image is on the selected USB device."));
                        return;
                    }
                } else if (choice!=QMessageBox::No) return;
            }
            if (info.unsignedCatalog) {
                if (QMessageBox::warning(this,"FFU",tr("This FFU has no signed catalog. Restore it anyway?"),
                    QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
                p.allowUnsignedFfu=true;
            }
        }
        if (mode->currentData().toInt()==ImageEntry && !revokedLoaders.isEmpty()) {
            QMessageBox warning(QMessageBox::Warning,T("MSG_338"),T("MSG_339").replace("%s",T("MSG_340")),
                                QMessageBox::Ok|QMessageBox::Cancel,this);
            warning.setTextFormat(Qt::PlainText);
            warning.setInformativeText(revokedLoaders.join("\n"));
            warning.setDefaultButton(QMessageBox::Cancel);
            if (warning.exec()!=QMessageBox::Ok) return;
        }
        if (!extraZip.isEmpty()) {
            if ((p.mode!=Media::Windows && p.mode!=Media::Uefi && p.mode!=Media::Isolinux) ||
                (p.mode==Media::Uefi && !imageHasEfi && !imageGrub)) {
                message(t.locale.startsWith("ru")?"ZIP требует режима ISO. Ctrl + ВЫБРАТЬ для отключения.":
                    "ZIP requires ISO mode. Use Ctrl + SELECT to remove it.");
                return;
            }
            if (fileOnSelectedDisk(extraZip) || !QFileInfo(extraZip).isFile() || !QFileInfo(extraZip).isReadable()) {
                message(T("MSG_073")+" "+extraZip);
                return;
            }
            p.extraZip=extraZip;
            // Stage where supported so ZIP errors occur before writing the USB drive.
            if (p.mode!=Media::Isolinux) p.stageDisk=true;
        }
        QMessageBox confirm(QMessageBox::Warning,"Fuscus",{},QMessageBox::Ok|QMessageBox::Cancel,this);
        confirm.setTextFormat(Qt::PlainText);
        confirm.setText(T("MSG_003").replace("%s",devices->currentText()));
        confirm.setInformativeText(devices->currentText()+" ("+selectedPath+")\n"+mode->currentText()+"\n"+
            p.input+(p.extraZip.isEmpty()?QString():"\nISO + ZIP · "+p.extraZip)+
            (test->isChecked()?"\n"+test->text():""));
        confirm.button(QMessageBox::Cancel)->setText(T("MSG_007"));
        confirm.setDefaultButton(QMessageBox::Cancel);
        if (confirm.exec()!=QMessageBox::Ok) return;

        if (p.extraZip.isEmpty() && mode->currentData().toInt()==ImageEntry && imageIsIso && imageHybrid &&
            (p.mode==Media::Windows || p.mode==Media::Uefi || p.mode==Media::Isolinux)) {
            if (!imageHasEfi && !imageGrub && p.mode!=Media::Isolinux) { launchDirect(input); return; }
            int choice=askHybrid(this,t);
            if (!choice) return;
            if (choice==2) { launchDirect(input); return; }
        }
        if (p.mode==Media::Uefi && !p.gpt && imageGrub) {
            const qint64 units=qMax(p.cluster/512,1);
            const qint64 gap=p.oldBios?2*((63+units-1)/units)*units*512:Media::MiB;
            const bool bundled=imageLegacyGrub && QFileInfo(p.assets+"/grub2/core.img").isReadable() &&
                QFileInfo(p.assets+"/grub2/core.img").size()<=gap-512;
            const bool generated=gap>=Media::MiB && QFileInfo("/usr/lib/grub/i386-pc/normal.mod").isReadable() &&
                !QStandardPaths::findExecutable("grub-mkimage").isEmpty();
            if (!bundled && !generated) {
                message(tr("No compatible BIOS GRUB core fits the selected partition layout."));
                return;
            }
        }
        if (p.mode==Media::Raw) { launchDirect(input); return; }
        if ((p.fs=="NTFS" || p.fs=="exFAT") && (p.mode==Media::Uefi || p.mode==Media::UefiNtfs ||
            p.extractedPersistence() || (p.mode==Media::Windows && (p.gpt || p.dualWindows))) &&
            QFileInfo(p.assets+"/uefi/uefi-ntfs.img").size()!=Media::MiB) {
            message(T("MSG_076"));
            return;
        }

        if ((p.mode==Media::Windows || p.mode==Media::Uefi || p.mode==Media::Isolinux) &&
            QFileInfo(p.input).size()>p.size && QSettings().value("size_check",true).toBool()) {
            message(T("MSG_089"));
            return;
        }
        for (const auto &tool : p.directTools()) {
            const QFileInfo file(tool);
            if (!file.isFile() || !file.isExecutable()) {
                message(T("MSG_206").replace("%s",tool));
                return;
            }
        }
        bool windowsImage=imageIsWindows &&
            (p.mode==Media::Windows || p.mode==Media::Portable);
        if (windowsImage) {
            p.windowsToGo=p.mode==Media::Portable;
            p.offlineDrives=p.windowsToGo;
            if (p.windowsToGo) {
                p.arch=imageInfo.portableArch;
                p.portableBiosOnly=imagePortableBiosOnly;
                p.portableToken=QUuid::createUuid().toString(QUuid::Id128);
            }
            p.major=imageInfo.major;
            p.win11=p.major>=11;
            p.build=imageInfo.build;
            p.uiLanguage=imageInfo.uiLanguage;
        }
        if (windowsImage && (p.windowsToGo || !imagePantherUnattend) &&
            (!imageInfo.valid() || imageInfo.major>=10)) {
            if (!askWindowsOptions(this,t,p,imageInfo,expertMode)) return;
        }

        temp=new QTemporaryDir(QStandardPaths::writableLocation(QStandardPaths::CacheLocation)+"/media-XXXXXX");
        if (!temp->isValid()) { state(Idle,temp->errorString()); return; }
        currentPlan=p;
        if (p.mode==Media::Portable) {
            state(Editions,T("MSG_202"));
            job.setFuture(QtConcurrent::run(Media::editions,p,temp->path()));
            return;
        }
        if (prepareBeforeAuthorization(p)) {
            state(Prepare,T("MSG_217").replace("%s",compactImageName()));
            job.setFuture(QtConcurrent::run(Media::prepare,currentPlan,temp->path()));
            return;
        }
        startSession();
    }

    void writeStagedImage()
    {
        QString command=currentPlan.quick?"quick":"write";
        state(Write,T("MSG_261").replace("%s",compactImageName()));
        bar->setValue(0);
        bar->setFormat("%p%");
        if (!currentPlan.surfaceProfile.isEmpty())
            command+=" check "+currentPlan.surfaceProfile;
        writeSessionCommand(command.toLatin1());
    }

    void finish(int code)
    {
        stopWriter.stop();
        disconnectProgress();
        // Preparation still owns the temporary tree until its watcher fires.
        if (task==Prepare && session) {
            writerExitedDuringPrepare=true;
            Media::cancelled=true;
            session=false;
            appendLog(QString::fromLocal8Bit(writer.readAllStandardError()));
            return;
        }
        if (sessionError.isEmpty() && Media::cancelled && (code!=0 || directIso || task==Backup)) code=9;
        if (task==Backup && !code && temp) {
            source.close();
            QString path=backupPath, dir=temp->path();
            state(Convert,T("MSG_313"));
            std::shared_ptr<Media::FfuIdentity> identity;
            QString capturePe;
            int capturePartition=0;
            if (path.endsWith(".ffu",Qt::CaseInsensitive)) {
                const bool ru=t.locale.startsWith("ru");
                const auto local=ru?tr("Локальная копия без подписи"):tr("Unsigned local backup");
                const auto signedCopy=ru?tr("Локальная копия с подписью PKCS#12"):tr("Sign local backup with PKCS#12");
                const auto optimized=ru?tr("GPT через WinPE DISM с изменением размера, без подписи OEM"):
                    tr("Resizable GPT via WinPE DISM, no OEM signature");
                const auto optimizedSigned=ru?tr("GPT через WinPE DISM с подписью PKCS#12"):
                    tr("Resizable GPT via WinPE DISM with PKCS#12 signature");
                QStringList methods={local,signedCopy};
                if (Media::portableAvailable("amd64")) methods<<optimized<<optimizedSigned;
                const auto choice=QInputDialog::getItem(this,"FFU",ru?tr("Вариант копии"):tr("Backup type"),
                    methods,0,false);
                if (choice.isEmpty()) { state(Idle,T("MSG_211")); return; }
                if (choice==optimized || choice==optimizedSigned) {
                    capturePe=QFileDialog::getOpenFileName(this,tr("Trusted x64 WinPE ISO (1903+)"),{},"ISO (*.iso *.ISO)");
                    if (capturePe.isEmpty()) { state(Idle,T("MSG_211")); return; }
                    bool ok=false;
                    capturePartition=QInputDialog::getInt(this,"DISM",ru?
                        tr("Изменяемый раздел GPT (0 — раздел Windows)"):
                        tr("Resizable GPT partition (0 for Windows)"),0,0,128,1,&ok);
                    if (!ok) { state(Idle,T("MSG_211")); return; }
                }
                if (choice==signedCopy || choice==optimizedSigned) {
                    const auto file=QFileDialog::getOpenFileName(this,"PKCS#12",{},"PKCS#12 (*.pfx *.p12)");
                    if (file.isEmpty()) { state(Idle,T("MSG_211")); return; }
                    bool ok=false;
                    auto password=QInputDialog::getText(this,"PKCS#12",ru?tr("Пароль"):tr("Password"),
                        QLineEdit::Password,{},&ok);
                    if (!ok) { state(Idle,T("MSG_211")); return; }
                    try { identity=Media::loadFfuIdentity(file,password); }
                    catch (const QString &error) { password.fill(QChar(0)); state(Idle,error); return; }
                    password.fill(QChar(0));
                }
            }
            job.setFuture(QtConcurrent::run([dir,path,identity,capturePe,capturePartition,sector=selected.sector]() -> QString {
                try {
                    auto raw=dir+"/disk.img", out=dir+"/export";
                    if (path.endsWith(".ffu",Qt::CaseInsensitive)) {
                        if (!capturePe.isEmpty())
                            Media::captureOptimizedFfu(raw,out,sector,capturePe,capturePartition,identity.get());
                        else Media::exportFfu(raw,out,sector,identity.get());
                    } else {
                        QString fmt=path.endsWith(".vhdx",Qt::CaseInsensitive)?"vhdx":"vpc";
                        QStringList args={"convert","-f","raw","-O",fmt};
                        if (fmt=="vhdx") args<<"-o"<<"subformat=fixed,force_size=on";
                        Media::run("qemu-img",args<<raw<<out);
                        Media::run("qemu-img",{"compare","-f","raw","-F",fmt,raw,out});
                    }
                    Media::require(!Media::cancelled,"MSG_211");
                    Media::require(QFile::rename(out,path),"MSG_065");
                    return {};
                } catch (const QString &error) { return error; }
            }));
            return;
        }
        auto err=writer.readAllStandardError().trimmed();
        if (!err.isEmpty()) appendLog(QString::fromLocal8Bit(err));
        QString errorKey=sessionError;
        sessionError.clear();
        session=false;
        QStringList ids={"MSG_050","MSG_214","MSG_058","MSG_064","MSG_065","MSG_064",
                         "MSG_212","MSG_055","MSG_075","MSG_211","MSG_010"};
        QString text;
        if (!errorKey.isEmpty()) text=T(errorKey);
        else if (code==126 || code==127) text=T("MSG_041");
        else {
            text=T(ids.value(code,"MSG_053"));
            if (code==0 && !directIso) text+=" · SHA-256 ✓";
        }
        state(Idle,text);
        refresh(true);
        if (!errorKey.isEmpty()) {
            bar->setValue(0);
            bar->setFormat(T(errorKey));
        } else if (code==0) {
            bar->setValue(100);
            bar->setFormat(T("MSG_210"));
        } else {
            bar->setValue(0);
            bar->setFormat(T(ids.value(code,"MSG_053")));
        }
    }

    void cancelOperation()
    {
        if (task==Idle) { close(); return; }
        if ((task==Write || task==Backup) &&
            QMessageBox::warning(this,T("MSG_049"),T("MSG_105"),
                QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
        if (task==Idle) return; // the writer may finish while the warning is open
        Media::cancelled=true;
        taskbar.set(-1);
        quit->setEnabled(false);
        message(T("MSG_201"));
        if (task==Prepare || task==Editions || task==Hash || task==Convert) return;
        if (directIso && session) {
            disconnectProgress();
            writer.closeWriteChannel();
            return;
        }
        if (task==Auth) {
            writer.closeWriteChannel();
            writer.terminate();
        } else {
            disconnectProgress();
            if (session) writer.closeWriteChannel();
            writer.terminate();
        }
        if (writer.state()!=QProcess::NotRunning) stopWriter.start(2500);
    }

public:
    bool eventFilter(QObject *object,QEvent *event) override
    {
        // A focused child may consume the key or Qt may dispatch a shortcut
        // instead of KeyPress. Neither should count as a standalone Alt.
        if (event->type()==QEvent::Shortcut || event->type()==QEvent::MouseButtonPress ||
            event->type()==QEvent::WindowDeactivate) altPressed=false;
        if (event->type()!=QEvent::KeyPress && event->type()!=QEvent::KeyRelease &&
            event->type()!=QEvent::ShortcutOverride) return false;
        auto widget=qobject_cast<QWidget*>(object);
        if (!widget || widget->window()!=this) return false;
        auto key=static_cast<QKeyEvent*>(event);
        if (key->key()!=Qt::Key_Alt) altPressed=false;
        else if (!key->isAutoRepeat()) {
            if (event->type()==QEvent::KeyPress) altPressed=!(key->modifiers() & ~Qt::AltModifier);
            if (event->type()==QEvent::KeyRelease && altPressed) {
                altPressed=false;
                if (task!=Idle && transferTime.isValid()) {
                    reportMode=(reportMode+1)%3;
                    if (reportMode==1 && !transferBytes) reportMode=2;
                    showTransfer();
                }
            }
        }
        return false;
    }

    void showEvent(QShowEvent *event) override
    {
        QWidget::showEvent(event);
        fitContentHeight();
    }

    void changeEvent(QEvent *event) override
    {
        QWidget::changeEvent(event);
        if (event->type()==QEvent::PaletteChange) {
            for (auto button : findChildren<QToolButton*>()) updateIcon(button);
            if (advDriveToggle) updateArrow(advDriveToggle,advDriveOpen);
            if (advFormatToggle) updateArrow(advFormatToggle,advFormatOpen);
        }
        if (event->type()==QEvent::FontChange || event->type()==QEvent::StyleChange)
            QTimer::singleShot(0,this,[this] { fitContentHeight(); });
        if (event->type()==QEvent::WindowStateChange && (isMaximized() || isFullScreen()))
            setWindowState(windowState() & ~(Qt::WindowMaximized | Qt::WindowFullScreen));
    }

    void openStartupImage(const QString &path)
    {
        QFileInfo file(path);
        if (!file.isFile() || !file.isReadable() || !file.size()) {
            message(T("MSG_064")+" "+path);
            return;
        }
        QScopedValueRollback<bool> lock(choosingTarget,true);
        openImage(file.absoluteFilePath());
    }

    explicit Window(Catalog &catalog) : t(catalog) {
        setAcceptDrops(true);
        label->setAcceptDrops(false);
        if (auto editor=liveSize->findChild<QLineEdit*>()) editor->setAcceptDrops(false);
        setWindowTitle("Fuscus");
        setWindowIcon(QIcon(":/rufus.ico"));
        setLayoutDirection(QLocale(t.locale).textDirection());
        setWindowFlag(Qt::WindowMaximizeButtonHint,false);


        auto root=new QVBoxLayout(this);
        root->setSizeConstraint(QLayout::SetNoConstraint);
        form->setMinimumWidth(388);
        root->setContentsMargins(14,10,14,8);
        root->setSpacing(4);
        auto formLayout=new QVBoxLayout(form);
        formLayout->setContentsMargins(0,0,0,0);
        formLayout->setSpacing(3);
        root->addWidget(form,1);

        auto labelFor=[&](const QString &key) {
            auto w=new QLabel(T(key));
            w->setSizePolicy(QSizePolicy::Preferred,QSizePolicy::Fixed);
            return w;
        };
        auto toolButton=[&](const QString &iconName,const QString &tip) {
            auto button=new QToolButton;
            button->setProperty("iconName",iconName);
            updateIcon(button);
            button->setIconSize(QSize(18,18));
            button->setAutoRaise(true);
            button->setToolTip(tip);
            button->setFixedSize(24,24);
            return button;
        };
        auto addHeader=[&](const QString &key) {
            auto row=new QHBoxLayout;
            row->setContentsMargins(0,5,0,2);
            row->setSpacing(8);
            auto text=new QLabel(T(key));
            auto font=text->font();
            font.setPointSizeF(font.pointSizeF()+4.0);
            font.setWeight(QFont::DemiBold);
            text->setFont(font);
            row->addWidget(text,0,Qt::AlignVCenter);
            auto line=new QFrame;
            line->setFixedHeight(2);
            line->setAutoFillBackground(true);
            line->setFrameShadow(QFrame::Plain);
            line->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Fixed);
            line->setBackgroundRole(QPalette::WindowText);
            row->addWidget(line,1,Qt::AlignVCenter);
            formLayout->addLayout(row);
        };

        // Drive properties
        addHeader("IDS_DRIVE_PROPERTIES_TXT");
        formLayout->addWidget(labelFor("IDS_DEVICE_TXT"));
        auto deviceRow=new QHBoxLayout;
        deviceRow->setSpacing(4);
        devices->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Fixed);
        devices->setMinimumHeight(23);
        devices->setMaxVisibleItems(12);
        saveBtn=toolButton("save",T("MSG_304"));
        deviceRow->addWidget(devices,1);
        deviceRow->addWidget(saveBtn);
        formLayout->addLayout(deviceRow);

        formLayout->addWidget(labelFor("IDS_BOOT_SELECTION_TXT"));
        auto bootRow=new QHBoxLayout;
        bootRow->setSpacing(4);
        setBootOptions();
        mode->setMinimumHeight(23);
        mode->setSizePolicy(QSizePolicy::Expanding,QSizePolicy::Fixed);
        mode->setToolTip(T("MSG_164"));
        hashBtn=toolButton("hash",T(QSettings().value("extra_hashes",true).toBool()?"MSG_919":"MSG_272"));
        hashBtn->setIconSize(QSize(20,20));
        selectBtn=new QToolButton;
        selectBtn->setText(T("IDC_SELECT").toUpper());
        selectBtn->setToolTip(T("MSG_165"));
        const int selectWidth=qMax(fontMetrics().horizontalAdvance(T("IDC_SELECT").toUpper()),
            fontMetrics().horizontalAdvance(T("IDC_DOWNLOAD").toUpper()));
        selectBtn->setMinimumSize(qMax(80,selectWidth+26),23);
        auto selectMenu=new QMenu(selectBtn);
        for (bool download : {false,true}) {
            auto text=T(download?"IDC_DOWNLOAD":"IDC_SELECT").toUpper();
            selectMenu->addAction(text,this,[this,download,text] {
                downloadMode=download;
                selectBtn->setText(text);
            });
        }
        selectBtn->setMenu(selectMenu);
        selectBtn->setPopupMode(QToolButton::MenuButtonPopup);
        selectBtn->setToolButtonStyle(Qt::ToolButtonTextOnly);
        connect(selectBtn,&QToolButton::clicked,this,[this] { selectImage(); });
        bootRow->addWidget(mode,1);
        bootRow->addWidget(hashBtn);
        bootRow->addWidget(selectBtn);
        formLayout->addLayout(bootRow);

        // Image option (shown for Windows images, as in Rufus 4.17)
        auto imageLayout=new QVBoxLayout(imageOptionRow);
        imageLayout->setContentsMargins(0,0,0,0);
        imageLayout->setSpacing(4);
        imageLayout->addWidget(labelFor("IDS_IMAGE_OPTION_TXT"));
        imageOption->addItem(T("MSG_117"),int(Media::Windows));
        imageOption->addItem(T("MSG_118"),int(Media::Portable));
        imageOption->setToolTip(T("MSG_305"));
        imageOption->setMinimumHeight(23);
        imageLayout->addWidget(imageOption);

        formLayout->addWidget(imageOptionRow);
        auto persist=new QVBoxLayout(liveRow);
        persist->setContentsMargins(0,0,0,0);
        persist->setSpacing(3);
        persist->addWidget(labelFor("MSG_123"));
        auto controls=new QHBoxLayout;
        liveSize->setSpecialValueText("0 ("+T("MSG_124")+")");
        liveSize->setToolTip(T("MSG_125"));
        liveUnits->setToolTip(T("MSG_126"));
        liveSize->setMinimumWidth(136);
        liveSlider->setToolTip(T("MSG_125"));
        controls->addWidget(liveSlider,1);
        controls->addWidget(liveSize);
        controls->addWidget(liveUnits);
        persist->addLayout(controls);
        liveRow->hide();
        formLayout->addWidget(liveRow);
        auto changeSize=[this](int value) {
            liveMiB=value?qMax<qint64>(256,qint64(value)*liveUnits->currentData().toInt()):0;
            options();
        };
        liveSize->setKeyboardTracking(false);
        connect(liveSlider,&QSlider::valueChanged,this,changeSize);
        connect(liveSize,&QSpinBox::valueChanged,this,changeSize);
        connect(liveUnits,&QComboBox::currentIndexChanged,this,[this] {
            int unit=liveUnits->currentData().toInt();
            // Keep the exact partition size when changing display units.
            if (unit<=0) return;
            options();
        });

        auto partitionGrid=new QGridLayout;
        partitionGrid->setHorizontalSpacing(42);
        partitionGrid->setVerticalSpacing(4);
        partitionGrid->setColumnStretch(0,1);
        partitionGrid->setColumnStretch(1,1);
        partitionGrid->addWidget(labelFor("IDS_PARTITION_TYPE_TXT"),0,0);
        partitionGrid->addWidget(labelFor("IDS_TARGET_SYSTEM_TXT"),0,1);
        scheme->setToolTip(T("MSG_163"));
        scheme->setMinimumHeight(23);
        target->setToolTip(T("MSG_150"));
        target->setMinimumHeight(23);
        partitionGrid->addWidget(scheme,1,0);
        partitionGrid->addWidget(target,1,1);
        formLayout->addLayout(partitionGrid);

        // Advanced drive properties expander
        advDriveToggle=new QToolButton;
        advDriveToggle->setAutoRaise(true);
        advDriveToggle->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        advDriveToggle->setToolTip(T("MSG_160"));
        advDriveToggle->setSizePolicy(QSizePolicy::Fixed,QSizePolicy::Fixed);
        formLayout->addWidget(advDriveToggle,0,Qt::AlignLeft);
        auto advDriveLayout=new QVBoxLayout(advDriveBox);
        advDriveLayout->setContentsMargins(0,0,0,0);
        advDriveLayout->setSpacing(2);
        listUsb->setText(T("IDC_LIST_USB_HDD"));
        listUsb->setToolTip(T("MSG_170"));
        oldBios->setText(T("IDC_OLD_BIOS_FIXES"));
        oldBios->setToolTip(T("MSG_169"));
        uefiValidation->setText(T("IDC_UEFI_MEDIA_VALIDATION"));
        uefiValidation->setToolTip(T("MSG_167"));
        advDriveLayout->addWidget(listUsb);
        advDriveLayout->addWidget(oldBios);
        advDriveLayout->addWidget(uefiValidation);
        formLayout->addWidget(advDriveBox);

        // Format options
        addHeader("IDS_FORMAT_OPTIONS_TXT");
        formLayout->addWidget(labelFor("IDS_LABEL_TXT"));
        label->setMaxLength(32);
        label->setToolTip(T("MSG_159"));
        label->setMinimumHeight(23);
        formLayout->addWidget(label);
        auto formatGrid=new QGridLayout;
        formatGrid->setHorizontalSpacing(42);
        formatGrid->setVerticalSpacing(4);
        formatGrid->setColumnStretch(0,1);
        formatGrid->setColumnStretch(1,1);
        formatGrid->addWidget(labelFor("IDS_FILE_SYSTEM_TXT"),0,0);
        formatGrid->addWidget(labelFor("IDS_CLUSTER_SIZE_TXT"),0,1);
        fs->setToolTip(T("MSG_157"));
        fs->setMinimumHeight(23);
        cluster->setToolTip(T("MSG_158"));
        cluster->setMinimumHeight(23);
        formatGrid->addWidget(fs,1,0);
        formatGrid->addWidget(cluster,1,1);
        formLayout->addLayout(formatGrid);

        // Advanced format options expander
        advFormatToggle=new QToolButton;
        advFormatToggle->setAutoRaise(true);
        advFormatToggle->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
        advFormatToggle->setToolTip(T("MSG_160"));
        advFormatToggle->setSizePolicy(QSizePolicy::Fixed,QSizePolicy::Fixed);
        formLayout->addWidget(advFormatToggle,0,Qt::AlignLeft);
        auto advFormatLayout=new QVBoxLayout(advFormatBox);
        advFormatLayout->setContentsMargins(0,0,0,0);
        advFormatLayout->setSpacing(2);
        quick->setText(T("IDC_QUICK_FORMAT"));
        quick->setChecked(true);
        quick->setToolTip(T("MSG_162"));
        extended->setText(T("IDC_EXTENDED_LABEL"));
        extended->setChecked(true);
        extended->setToolTip(T("MSG_166"));
        test->setText(T("IDC_BAD_BLOCKS"));
        test->setToolTip(T("MSG_161"));
        passes->addItem(T("MSG_034").replace("%d","1"),"1");
        passes->addItem(T("MSG_035").replace("%d","2").replace("%s","").trimmed(),"2");
        for (QString type : {"SLC","MLC","TLC"})
            passes->addItem(T("MSG_035").replace("%d","4").replace("%s",T("MSG_087").replace("%s",type)),
                "4"+type);
        advFormatLayout->addWidget(quick);
        advFormatLayout->addWidget(extended);
        auto badRow=new QGridLayout;
        badRow->setHorizontalSpacing(8);
        badRow->setColumnStretch(0,1);
        passes->setMinimumWidth(173);
        passes->setSizeAdjustPolicy(QComboBox::AdjustToContents);
        badRow->addWidget(test,0,0);
        badRow->addWidget(passes,0,1);
        advFormatLayout->addLayout(badRow);
        formLayout->addWidget(advFormatBox);


        // Status
        addHeader("IDS_STATUS_TXT");
        bar->setRange(0,100);
        bar->setValue(0);
        bar->setFormat(T("MSG_210"));
        bar->setFixedHeight(23);
        connect(bar,&QProgressBar::valueChanged,this,[this](int value) {
            if (task!=Idle && bar->maximum()>0 && !Media::cancelled)
                taskbar.set(value);
        });
        root->addWidget(bar);
        root->addSpacing(10);

        auto bottom=new QHBoxLayout;
        bottom->setSpacing(2);
        langBtn=toolButton("lang",T("MSG_273"));
        aboutBtn=toolButton("info",T("MSG_302"));
        settingsBtn=toolButton("settings",T("MSG_301"));
        logBtn=toolButton("log",T("MSG_303"));
        auto languages=new QMenu(langBtn);
        for (const auto &id : t.languages.keys()) {
            auto action=languages->addAction(t.languages[id],this,[this,id] {
                if (task!=Idle) return;
                QSettings().setValue("locale",id);
                t.locale=id;
                qApp->exit(42);
            });
            action->setCheckable(true);
            action->setChecked(id==t.locale);
        }
        langBtn->setMenu(languages);
        langBtn->setPopupMode(QToolButton::InstantPopup);
        connect(aboutBtn,&QToolButton::clicked,this,[this] { showAbout(); });
        connect(settingsBtn,&QToolButton::clicked,this,[this] { showSettings(); });
        connect(logBtn,&QToolButton::clicked,this,[this] { showLog(); });
        statusTimeout.setSingleShot(true);
        connect(&statusTimeout,&QTimer::timeout,this,[this] { updateCount(disks.size(),true); });
        qApp->installEventFilter(this);
        // Main message loop shortcuts and PrintStatusTimeout in src/rufus.c.
        new QShortcut(QKeySequence("Ctrl+L"),this,[this] { showLog(); });
        auto toggle=[this](QString keys,QString name,auto action,bool idleOnly=true) {
            auto shortcut=new QShortcut(QKeySequence(keys),this);
            shortcut->setAutoRepeat(false);
            connect(shortcut,&QShortcut::activated,this,[this,name,action,idleOnly] {
                if (idleOnly && (task!=Idle || choosingTarget)) return;
                const bool enabled=action();
                statusMessage(T(enabled?"MSG_250":"MSG_251").replace("%s",T(name)));
            });
        };
        auto special=[this](const char *keys,Media::Mode action) {
            auto key=new QShortcut(QKeySequence(keys),this);
            key->setAutoRepeat(false);
            connect(key,&QShortcut::activated,this,[this,action] {
                if (task!=Idle || choosingTarget || devices->currentIndex()<0 || devices->currentIndex()>=disks.size()) return;
                mode->setCurrentIndex(1);
                setBootOptions();
                mode->addItem(actionName(action),int(action));
                mode->setCurrentIndex(mode->count()-1);
                statusMessage(actionName(action)+" · "+T("IDC_START"));
            });
        };
        special("Alt+Z",Media::Zero);
        special("Ctrl+Alt+Z",Media::FastZero);
        special("Alt+C",Media::ResetUsb);
        special("Alt+P",Media::ToggleEsp);
        auto preference=[&](const char *keys,const char *msg,const char *key,bool initial=false) {
            toggle(keys,msg,[this,key,initial] {
                QSettings settings;
                const bool enabled=!settings.value(key,initial).toBool();
                settings.setValue(key,enabled);
                if (QString(key)=="ignore_marker" && !input.isEmpty()) detect(input);
                options();
                return enabled;
            });
        };
        preference("Alt+A","MSG_349","rufus_mbr");
        preference("Alt+L","MSG_254","large_fat");
        preference("Alt+N","MSG_260","ntfs_compress");
        preference("Alt+Q","MSG_290","ntfs_index");
        preference("Alt+M","MSG_319","ignore_marker");
        preference("Alt+S","MSG_252","size_check",true);
        auto inventory=[&](const char *keys,QString name,bool *enabled) {
            toggle(keys,name,[this,enabled] {
                *enabled=!*enabled;
                refresh(true);
                return *enabled;
            });
        };
        inventory("Alt+G",t.locale.startsWith("ru")?"Виртуальные диски":"Virtual disks",&virtualDisks);
        inventory("Alt+W","VMware",&vmwareDisks);
        inventory("Ctrl+Alt+F",t.locale.startsWith("ru")?"Съёмные диски вне USB":"Non-USB removable disks",&removableDisks);
        auto createDisk=new QShortcut(QKeySequence("Ctrl+Alt+G"),this);
        createDisk->setAutoRepeat(false);
        connect(createDisk,&QShortcut::activated,this,[this] {
            if (task!=Idle || choosingTarget) return;
            QScopedValueRollback<bool> lock(choosingTarget,true);
            const bool ru=t.locale.startsWith("ru");
            QString title=ru?"Создать виртуальный диск GPT":"Create GPT virtual disk";
            bool ok=false;
            const int mib=QInputDialog::getInt(this,title,ru?"Размер, МиБ":"Size in MiB",4096,256,1048576,1,&ok);
            if (!ok) return;
            Media::Plan plan;
            plan.mode=Media::Format;
            plan.size=mib*Media::MiB;
            plan.autorun=false;
            plan.fs=QInputDialog::getItem(this,title,T("IDS_FILE_SYSTEM_TXT"),
                {"FAT32","NTFS","exFAT","ext2","ext3","ext4"},0,false,&ok);
            if (!ok) return;
            plan.largeFat=plan.fs=="FAT32" && (mib>32768 || QSettings().value("large_fat").toBool());
            plan.cluster=Media::clusterSizes(plan.fs,plan.size,512).preferred;
            if (plan.cluster==1) plan.cluster=0;
            QString path=QFileDialog::getSaveFileName(this,title,"fuscus.img","IMG (*.img);;VHD (*.vhd);;VHDX (*.vhdx)");
            if (path.isEmpty()) return;
            if (QFileInfo(path).suffix().isEmpty()) path+=".img";
            if (QFileInfo::exists(path)) { message(T("MSG_065")); return; }
            backupPath=path;
            state(Convert,title);
            job.setFuture(QtConcurrent::run([plan,path]() -> QString {
                try { Media::createVirtualDisk(plan,path); return {}; }
                catch (const QString &error) { return error; }
            }));
        });
        auto staged=new QShortcut(QKeySequence("Alt+V"),this);
        staged->setAutoRepeat(false);
        connect(staged,&QShortcut::activated,this,[this] {
            if (task!=Idle || choosingTarget) return;
            const bool value=!QSettings().value("stage_disk",false).toBool();
            QSettings().setValue("stage_disk",value);
            statusMessage(T(value?"MSG_250":"MSG_251").replace("%s",
                t.locale.startsWith("ru")?"Подготовка образа до записи":"Prepare disk image before writing"));
        });
        auto reset=new QShortcut(QKeySequence("Alt+R"),this);
        reset->setAutoRepeat(false);
        connect(reset,&QShortcut::activated,this,[this] {
            if (task!=Idle || choosingTarget) return;
            if (QMessageBox::question(this,"Fuscus",t.locale.startsWith("ru")?
                "Сбросить настройки Fuscus и заново открыть окно?":"Reset Fuscus settings and reopen the window?",
                QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
            QSettings settings;
            settings.clear();
            settings.sync();
            if (settings.status()!=QSettings::NoError) { message(T("MSG_249")); return; }
            applyColorScheme({});
            qApp->exit(43);
        });
        auto clearCache=new QShortcut(QKeySequence("Alt+D"),this);
        clearCache->setAutoRepeat(false);
        connect(clearCache,&QShortcut::activated,this,[this] {
            if (task!=Idle || choosingTarget) return;
            QScopedValueRollback<bool> lock(choosingTarget,true);
            const auto location=QStandardPaths::writableLocation(QStandardPaths::CacheLocation);
            if (location.isEmpty() || QFileInfo(location).isSymLink()) { message(T("MSG_065")); return; }
            const QDir cache(location);
            QStringList files;
            for (const auto &name : {"diskcopy.dll","grldr"})
                if (cache.exists(name)) files<<name;
            const bool ru=t.locale.startsWith("ru");
            if (files.isEmpty()) {
                statusMessage(ru?"Кэш загрузчиков пуст":"Boot file cache is empty");
                return;
            }
            if (QMessageBox::question(this,"Fuscus",(ru?"Удалить из кэша загрузчики?":"Delete cached boot files?")
                +QString("\n")+files.join(", "),QMessageBox::Yes|QMessageBox::No,QMessageBox::No)!=QMessageBox::Yes) return;
            for (const auto &name : files)
                if (!QFile::remove(cache.filePath(name))) { message(T("MSG_065")); return; }
            statusMessage(ru?"Кэш загрузчиков очищен":"Boot file cache cleared");
        });
        auto adjustPriority=[this](int delta) {
            priority=qBound(-2,priority+delta,2);
            QSettings().setValue("writer_priority",priority);
            sendPriority();
            statusMessage(T("MSG_318").replace("%d",QString::number(priority)));
        };
        auto plus=new QShortcut(this);
        plus->setKeys({QKeySequence("Alt++"),QKeySequence("Alt+="),QKeySequence("Alt+Shift++")});
        connect(plus,&QShortcut::activated,this,[adjustPriority] { adjustPriority(1); });
        new QShortcut(QKeySequence("Alt+-"),this,[adjustPriority] { adjustPriority(-1); });
        preference("Alt+,",t.locale.startsWith("ru")?"Дополнительная блокировка flock":"Additional flock lock",
            "advisory_lock");
        new QShortcut(QKeySequence("Alt+X"),this,[this] {
            if (task!=Idle || choosingTarget) return;
            auto command=mediaSettings(qEnvironmentVariable("XDG_CURRENT_DESKTOP"));
            QProcess settings;
            auto env=QProcessEnvironment::systemEnvironment();
            if (env.contains("FUSCUS_APPDIR")) env.remove("QT_PLUGIN_PATH");
            settings.setProcessEnvironment(env);
            if (!command.isEmpty()) {
                settings.setProgram(command.takeFirst());
                settings.setArguments(command);
                if (settings.startDetached()) return;
            }
            statusMessage(t.locale.startsWith("ru")?"Откройте настройки съёмных носителей рабочего стола":
                "Open your desktop’s removable media settings");
        });
        auto releases=[this](const QString &keys,bool previews) {
            new QShortcut(QKeySequence(keys),this,[this,previews] {
                if (task!=Idle || choosingTarget) return;
                QScopedValueRollback<bool> lock(choosingTarget,true);
                bool cancelled=false;
                const auto list=Download::githubReleases(this,t,true,&cancelled);
                if (cancelled) return;
                const auto url=Download::fuscusRelease(list,previews);
                if (url.isEmpty()) {
                    statusMessage(T(list.isEmpty()?"MSG_245":"MSG_247"));
                    return;
                }
                const auto title=t.locale.startsWith("ru")?"Открыть выпуск Fuscus на GitHub?":
                    "Open the Fuscus release on GitHub?";
                QMessageBox box(QMessageBox::Question,"Fuscus",title,QMessageBox::Yes|QMessageBox::No,this);
                box.setTextFormat(Qt::PlainText);
                box.setInformativeText(url.toString(QUrl::FullyEncoded));
                if (box.exec()==QMessageBox::Yes && !QDesktopServices::openUrl(url)) statusMessage(url.toString());
            });
        };
        releases("Alt+Y",false);
        releases("Ctrl+Alt+Y",true);
        auto opticalImage=new QShortcut(QKeySequence("Alt+O"),this);
        opticalImage->setAutoRepeat(false);
        connect(opticalImage,&QShortcut::activated,this,[this] { saveOpticalImage(); });
        toggle("Alt+B","MSG_256",[] {
            QSettings settings;
            const bool enabled=!settings.value("detect_fake_drives",true).toBool();
            settings.setValue("detect_fake_drives",enabled);
            return enabled;
        });
        toggle("Alt+F","MSG_253",[this] {
            listUsb->toggle();
            return listUsb->isChecked();
        });
        toggle("Ctrl+Alt+D",t.locale.startsWith("ru")?"Тёмная тема":"Dark mode",[] {
            const bool dark=QApplication::palette().color(QPalette::Window).lightness()>127;
            const QString scheme=dark?"dark":"light";
            QSettings().setValue("color_scheme",scheme);
            applyColorScheme(scheme);
            return dark;
        });
        toggle("Ctrl+Alt+E","MSG_347",[this] {
            expertMode=!expertMode;
            QSettings().setValue("expert_mode",expertMode);
            return expertMode;
        });
        toggle("Ctrl+P","MSG_336",[] {
            bool enabled=!QSettings().value("persistent_log",false).toBool();
            QSettings().setValue("persistent_log",enabled);
            return enabled;
        },false);
        toggle("Alt+H","MSG_312",[this] {
            bool enabled=!QSettings().value("extra_hashes",true).toBool();
            QSettings().setValue("extra_hashes",enabled);
            hashBtn->setToolTip(T(enabled?"MSG_919":"MSG_272"));
            return enabled;
        });
        toggle("Alt+E","MSG_266",[this] {
            dualWindows=!dualWindows;
            QSettings().setValue("dual_windows",dualWindows);
            if (effectiveMode()==Media::Windows) {
                lastModeData=-1;
                options();
            }
            return dualWindows;
        });
        toggle("Alt+.","MSG_270",[this] {
            const bool enabled=!QSettings().value("usb_debug",false).toBool();
            QSettings().setValue("usb_debug",enabled);
            refresh(true);
            return enabled;
        });
        toggle("Alt+U","MSG_263",[this] {
            const bool enabled=!QSettings().value("size_iec",false).toBool();
            QSettings().setValue("size_iec",enabled);
            refresh(true);
            return enabled;
        });
        auto isoToggle=[&](const char *shortcut,const char *message,const char *key,bool initial) {
            toggle(shortcut,message,[key,initial] {
                QSettings settings;
                const bool value=!settings.value(key,initial).toBool();
                settings.setValue(key,value);
                return value;
            });
        };
        isoToggle("Alt+J","MSG_257","iso_joliet",true);
        isoToggle("Alt+K","MSG_258","iso_rock_ridge",true);
        isoToggle("Alt+T","MSG_269","iso_preserve_times",false);
        toggle("Alt+I","MSG_262",[this] {
            isoEnabled=!isoEnabled;
            if (!input.isEmpty()) {
                detect(input);
                lastModeData=-1;
                options();
            }
            return isoEnabled;
        });
        for (auto shortcut : findChildren<QShortcut*>(QString(),Qt::FindDirectChildrenOnly)) {
            shortcut->setAutoRepeat(false);
            addRussianKeys(shortcut);
        }
        bottom->addWidget(langBtn);
        bottom->addWidget(aboutBtn);
        bottom->addWidget(settingsBtn);
        bottom->addWidget(logBtn);
        bottom->addStretch();
        start->setText(T("IDC_START").toUpper());
        start->setToolTip(T("MSG_171"));
        start->setMinimumSize(80,24);
        quit->setText(T("IDCANCEL").toUpper());
        quit->setMinimumSize(80,24);
        bottom->addWidget(start);
        bottom->addSpacing(14);
        bottom->addWidget(quit);
        root->addLayout(bottom);
        root->addSpacing(10);

        deviceCount=new QLabel;
        deviceCount->setTextFormat(Qt::PlainText);
        deviceCount->setSizePolicy(QSizePolicy::Ignored,QSizePolicy::Fixed);
        auto footer=new QHBoxLayout;
        auto divider=new QFrame;
        divider->setFixedHeight(fontMetrics().height());
        divider->setFrameShape(QFrame::VLine);
        divider->setFrameShadow(QFrame::Sunken);
        elapsed=new QLabel;
        elapsed->setMinimumWidth(fontMetrics().horizontalAdvance("00:00:00"));
        footer->addWidget(deviceCount,1);
        footer->addWidget(divider);
        footer->addWidget(elapsed);
        root->addLayout(footer);

        connect(&watcher,&QFileSystemWatcher::directoryChanged,this,[this] {
            if (task==Idle) refresh();
        });
        watchBlockEvents();
        watcher.addPath("/sys/block");
        watcher.addPath("/dev");
        refreshTimer.setInterval(500);
        connect(&refreshTimer,&QTimer::timeout,this,[this] {
            if (task==Idle) refresh();
            else elapsed->setText(QTime(0,0).addSecs(operationTime.elapsed()/1000).toString("hh:mm:ss"));
        });
        refreshTimer.start();

        connect(devices,&QComboBox::currentIndexChanged,this,[this] {
            updateCount(disks.size(), true);
            updateDevice();
        });
        connect(mode,&QComboBox::currentIndexChanged,this,[this] { options(); });
        connect(scheme,&QComboBox::currentIndexChanged,this,[this] {
            preferredScheme=scheme->currentData().toInt();
            options();
        });
        connect(fs,&QComboBox::currentIndexChanged,this,[this] { options(); });
        connect(imageOption,&QComboBox::currentIndexChanged,this,[this] {
            options();
        });
        connect(listUsb,&QCheckBox::toggled,this,[this] { refresh(true); });
        connect(label,&QLineEdit::textEdited,this,[this](const QString &text) { customLabel=text; });
        connect(hashBtn,&QToolButton::clicked,this,[this] { hashImage(); });
        connect(start,&QPushButton::clicked,this,[this] { begin(); });
        connect(quit,&QPushButton::clicked,this,[this] { cancelOperation(); });
        connect(saveBtn,&QToolButton::clicked,this,[this] {
            if (task!=Idle || choosingTarget) return;
            QScopedValueRollback<bool> lock(choosingTarget,true);
            if (devices->currentIndex()<0 || devices->currentIndex()>=disks.size()) { message(T("MSG_061")); return; }
            selected=disks.at(devices->currentIndex());
            selectedPath=selected.path;
            QString path=QFileDialog::getSaveFileName(this,T("MSG_095"),"fuscus.img",
                "IMG (*.img);;VHD (*.vhd);;VHDX (*.vhdx);;FFU (*.ffu)");
            if (path.isEmpty()) return;
            if (QFileInfo::exists(path)) { message(T("MSG_065")); return; }
            if (fileOnSelectedDisk(path)) {
                message(tr("The image file is on the selected USB device."));
                return;
            }
            const bool ffu=path.endsWith(".ffu",Qt::CaseInsensitive);
            if (ffu && selected.sector!=512 && selected.sector!=4096) { message(T("MSG_052")); return; }
            if (ffu || path.endsWith(".vhd",Qt::CaseInsensitive) || path.endsWith(".vhdx",Qt::CaseInsensitive)) {
                backupPath=path;
                delete temp;
                temp=new QTemporaryDir(QFileInfo(path).absolutePath()+"/.fuscus-XXXXXX");
                if (!temp->isValid()) { state(Idle,temp->errorString()); return; }
                path=temp->filePath("disk.img");
            }
            launchDirect(path,true);
        });

        connect(advDriveToggle,&QToolButton::clicked,this,[this] {
            advDriveOpen=!advDriveOpen;
            QSettings().setValue("advanced_device",advDriveOpen);
            setBootOptions();
            setExpander(advDriveToggle,advDriveBox,advDriveOpen,"MSG_119","MSG_121","MSG_122");
        });
        connect(advFormatToggle,&QToolButton::clicked,this,[this] {
            advFormatOpen=!advFormatOpen;
            QSettings().setValue("advanced_format",advFormatOpen);
            setExpander(advFormatToggle,advFormatBox,advFormatOpen,"MSG_120","MSG_121","MSG_122");
        });
        setExpander(advDriveToggle,advDriveBox,advDriveOpen,"MSG_119","MSG_121","MSG_122");
        setExpander(advFormatToggle,advFormatBox,advFormatOpen,"MSG_120","MSG_121","MSG_122");

        connect(&job,&QFutureWatcher<QString>::finished,this,[this] {
            QString result=job.result();
            if (task==Hash) {
                if (Media::cancelled) { state(Idle,T("MSG_211")); bar->setFormat(T("MSG_211")); return; }
                state(Idle,T("MSG_210"));
                showText(T("MSG_314"),result);
                return;
            }
            if (task==Editions) {
                if (Media::cancelled) { cancelSession(); return; }
                if (result.startsWith('!')) { cancelSession(result.mid(1)); return; }
                bool ok=false;
                auto item=QInputDialog::getItem(this,T("MSG_130"),T("MSG_131"),result.split('\n'),0,false,&ok);
                if (!ok) { cancelSession(); return; }
                currentPlan.edition=currentPlan.index=item.section(' ',0,0).toInt();
                state(Prepare,T("MSG_217").replace("%s","WinPE"));
                job.setFuture(QtConcurrent::run(Media::preparePortableBoot,currentPlan,temp->path()));
                return;
            }
            if (task==Prepare) {
                if (writerExitedDuringPrepare) {
                    writerExitedDuringPrepare=false;
                    cancelSession("MSG_214");
                    return;
                }
                if (Media::cancelled) { cancelSession(); return; }
                if (!result.isEmpty()) { cancelSession(result); return; }
                if (currentPlan.mode==Media::Portable || prepareBeforeAuthorization(currentPlan)) {
                    startSession();
                    return;
                }
                if (directIso) {
                    state(Write,T("MSG_233"));
                    setIndeterminate();
                    if (!directLiveReply.isEmpty()) writeSessionCommand(directLiveReply);
                    else if (directGrub.isEmpty()) writeSessionCommand("done");
                    else {
                        writer.write("grub "+QByteArray::number(directGrub.size())+"\n");
                        writer.write(directGrub);
                        writer.closeWriteChannel();
                    }
                    return;
                }
                writeStagedImage();
                return;
            }
            if (task==Convert) {
                if (Media::cancelled) { state(Idle,T("MSG_211")); bar->setFormat(T("MSG_211")); return; }
                QString text=result.isEmpty()?T("MSG_216").replace("%s",backupPath):T(result);
                state(Idle,text);
                refresh(true);
                bar->setFormat(result.isEmpty()?T("MSG_210"):T(result));
                return;
            }
        });
        stopWriter.setSingleShot(true);
        connect(&stopWriter,&QTimer::timeout,&writer,&QProcess::kill);
        connect(&writer,&QProcess::finished,this,[this](int code,QProcess::ExitStatus exit) {
            finish(exit==QProcess::NormalExit?code:-1);
        });
        connect(&writer,&QProcess::errorOccurred,this,[this](QProcess::ProcessError error) {
            if (error==QProcess::FailedToStart) finish(1);
        });

        // Fit both layouts without leaving a blank image row above Status.
        ensurePolished();
        imageOptionRow->hide();
        formLayout->setSpacing(3);
        const QSize normal=root->sizeHint();
        imageOptionRow->show();
        formLayout->setSpacing(1);
        // Reserve the width once. Height follows the visible rows, including
        // restored expander settings and the image-specific controls.
        setFixedWidth(qMax(normal.width(),root->sizeHint().width()));
        geometryReady=true;
        expertMode=QSettings().value("expert_mode",false).toBool();
        if (!QSettings().value("advanced_device",true).toBool()) advDriveToggle->click();
        if (!QSettings().value("advanced_format",true).toBool()) advFormatToggle->click();
        uefiValidation->setChecked(QSettings().value("runtime_validation",false).toBool());
        uefiValidation->setProperty("remembered",uefiValidation->isChecked());
        connect(uefiValidation,&QCheckBox::clicked,this,[](bool checked) {
            QSettings().setValue("runtime_validation",checked);
        });
        options();
        refresh(true);
    }
};

#include "window-test.h"

#include "fido-cli.h"

int main(int argc,char **argv)
{
    if (argc>1 && !strcmp(argv[1],"--windows-cli")) {
        --argc;
        ++argv;
        QCoreApplication app(argc,argv);
        return Download::windowsCli(app);
    }
    if (argc>1 && !strcmp(argv[1],"--download-windows")) {
        if (argc!=3 && argc!=4) {
            fprintf(stderr,"Usage: fuscus --download-windows {10|10-cn|11-x64|11-arm64|11-x64-cn|11-arm64-cn} [locale]\n");
            return 2;
        }
        QApplication app(argc,argv);
        Catalog catalog;
        if (argc==4) catalog.locale=QString::fromLocal8Bit(argv[3]);
        const auto page=Download::windowsPage(QString::fromLocal8Bit(argv[2]),catalog.locale);
        if (page.isEmpty()) return 2;
#ifdef FUSCUS_WEBENGINE
        const auto path=Download::selectWindowsIso(nullptr,page,catalog);
        if (path.isEmpty()) return 1;
        puts(QFile::encodeName(path).constData());
        return 0;
#else
        fprintf(stderr,"This build requires the system browser for Windows ISO downloads.\n");
        return QDesktopServices::openUrl(page)?0:1;
#endif
    }
    QApplication app(argc,argv);
    app.setDesktopFileName("fuscus");
    QApplication::setStyle("Fusion");
    app.setOrganizationName("B1ackOS");
    app.setApplicationName("Fuscus");
    applyColorScheme(QSettings().value("color_scheme").toString());
    app.setWindowIcon(QIcon(":/rufus.ico"));
    if (app.arguments().contains("--smoke-test")) {
        QTemporaryDir config;
        if (!config.isValid()) return 9;
        QSettings::setPath(QSettings::NativeFormat,QSettings::UserScope,config.path());
        Catalog catalog;
        if (catalog.languages.size()!=38) return 2;
        // X11 delivers ConfigureNotify asynchronously after a resize.
        auto settle=[&](QWidget &window) {
            QElapsedTimer timer;
            timer.start();
            do {
                QGuiApplication::sync();
                app.processEvents();
                if (window.size()==window.minimumSize() && window.windowHandle()->isExposed()) break;
                QThread::msleep(5);
            } while (timer.elapsed()<1000);
        };
        for (const auto &locale : catalog.languages.keys()) {
            catalog.locale=locale;
            if (catalog("MSG_003").isEmpty() || catalog("IDC_START")=="IDC_START") return 3;
            Window w(catalog);
            w.show();
            settle(w);
            w.ensurePolished();
            w.layout()->activate();
            if ((w.windowFlags() & Qt::WindowMaximizeButtonHint) || w.minimumSize()!=w.maximumSize()) return 5;
            if (catalog("MSG_003")=="MSG_003" || catalog("IDC_START").isEmpty()) return 4;
            for (auto check : w.findChildren<QCheckBox*>()) {
                if (check->isEnabled()!=(check->text()==catalog("IDC_LIST_USB_HDD"))) return 7;
            }
            const auto initialSize=w.size();
            for (auto button : w.findChildren<QToolButton*>()) {
                if (button->toolButtonStyle()!=Qt::ToolButtonTextBesideIcon) continue;
                button->click();
                settle(w);
                if (w.width()!=initialSize.width() || w.height()>=initialSize.height() ||
                    w.minimumSize()!=w.maximumSize()) {
                    qWarning()<<"collapse"<<locale<<initialSize<<w.size()<<button->text();
                    return 6;
                }
                button->click();
                settle(w);
                if (w.size()!=initialSize || w.minimumSize()!=w.maximumSize()) {
                    qWarning()<<"expand"<<locale<<initialSize<<w.size()<<button->text();
                    return 6;
                }
            }
            for (auto combo : w.findChildren<QComboBox*>()) {
                if (combo->count()<2) continue;
                int old=combo->currentIndex();
                for (int i=0;i<combo->count();i++) combo->setCurrentIndex(i);
                combo->setCurrentIndex(old);
            }
            for (auto check : w.findChildren<QCheckBox*>()) check->click();
            settle(w);
        }
        catalog.locale="ru-RU";
        if (!checkWindowsDialog(catalog)) return 10;
        Window fixture(catalog);
        fixture.show();
        settle(fixture);
        if (!checkWindowChoices(fixture)) return 8;
        QTemporaryFile test;
        if (!test.open() || test.write("abc")!=3 || !test.flush()) return 1;
        if (hashes(test.fileName(),false).contains("SHA-512") ||
            !hashes(test.fileName(),true).contains("SHA-512 ddaf35a193617aba")) return 11;
        return digest(test.fileName())=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"?0:1;
    }
    Catalog catalog;
    QDir().mkpath(QStandardPaths::writableLocation(QStandardPaths::CacheLocation));
    QString argument=app.arguments().value(1);
    for (;;) {
        Window window(catalog);
        window.show();
        if (!argument.isEmpty() && !argument.startsWith('-')) {
            window.openStartupImage(argument);
            argument.clear();
        }
        int rc=app.exec();
        if (rc==43) catalog=Catalog();
        else if (rc!=42) return rc;
    }
}
