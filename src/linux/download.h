// SPDX-License-Identifier: GPL-3.0-or-later
// Linux counterpart of the select/download control in src/net.c and src/rufus.c.
#pragma once
namespace Download {
inline QString curlPath()
{
    const auto root=qEnvironmentVariable("FUSCUS_APPDIR");
    const auto path=root+"/tools/curl";
    return !root.isEmpty() && QFileInfo(path).isExecutable()?path:QString("/usr/bin/curl");
}

inline bool validUrl(const QUrl &url)
{
    return url.isValid() && url.scheme()=="https" && !url.host().isEmpty() &&
        url.userInfo().isEmpty() && !url.hasFragment();
}

inline bool validImage(const QString &file,bool efi);
}
#include "windows-download.h"
namespace Download {
// Same vendor repository as Rufus CheckForDBXUpdates. The downloaded
// object serves only as a reference database for image diagnostics.
inline QString refreshReferenceDbx(QWidget *parent,Catalog &t)
{
    const auto cache=Media::Revocation::referenceDbxCache();
    if (!QDir().mkpath(cache)) return t("MSG_065");
    QProgressDialog progress(t("MSG_085").replace("%s","UEFI DBX"),t("MSG_007"),0,4,parent);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    QStringList updated,failed;
    int done=0;
    for (const QString &arch : {"ia32","x64","arm","aarch64"}) {
        QTemporaryFile file(cache+"/download-XXXXXX");
        if (!file.open()) return t("MSG_065");
        file.close();
        const QString name="dbx_"+arch+".efiauth2";
        QProcess curl;
        curl.start(curlPath(),{"-q","--fail","--silent","--proto","=https",
            "--connect-timeout","10","--max-time","30","--max-filesize","16777216",
            "--output",file.fileName(),"--",
            "https://raw.githubusercontent.com/microsoft/secureboot_objects/main/PostSignedObjects/SignedByKEK2023/"+name});
        while (!curl.waitForFinished(100) && curl.state()!=QProcess::NotRunning) {
            QApplication::processEvents();
            if (progress.wasCanceled()) {
                curl.kill();
                curl.waitForFinished();
                return t("MSG_211");
            }
        }
        bool saved=false;
        QFile downloaded(file.fileName());
        if (curl.exitStatus()==QProcess::NormalExit && curl.exitCode()==0 &&
            downloaded.open(QIODevice::ReadOnly) && downloaded.size()<=16*Media::MiB) {
            const auto bytes=downloaded.readAll();
            if (Media::Revocation::validReferenceDbx(bytes)) {
                QSaveFile output(cache+"/"+name);
                saved=output.open(QIODevice::WriteOnly) && output.write(bytes)==bytes.size() && output.commit();
            }
        }
        (saved?updated:failed)<<arch;
        progress.setValue(++done);
        if (progress.wasCanceled()) return t("MSG_211");
    }
    QStringList results;
    if (!updated.isEmpty()) results<<t("MSG_210")+" — "+updated.join(", ");
    if (!failed.isEmpty()) results<<t("MSG_081")+" — "+failed.join(", ");
    return results.join("\n");
}

inline QJsonArray githubReleases(QWidget *parent,Catalog &t,bool fuscus,bool *cancelled=nullptr)
{
    const auto repo=fuscus?"b1acknet/fuscus":"pbatard/UEFI-Shell";
    QProgressDialog progress(fuscus?t("MSG_243"):t("MSG_085").replace("%s","UEFI Shell"),t("MSG_007"),0,0,parent);
    progress.setWindowModality(Qt::WindowModal);
    progress.setMinimumDuration(0);
    QProcess curl;
    curl.start(curlPath(),{"-q","--fail","--silent","--proto","=https",
        "--connect-timeout","10","--max-time","30","--max-filesize","2097152",
        "--",QString("https://api.github.com/repos/%1/releases?per_page=20").arg(repo)});
    QByteArray data;
    while (!curl.waitForFinished(100) && curl.state()!=QProcess::NotRunning) {
        data+=curl.readAllStandardOutput();
        QApplication::processEvents();
        if (progress.wasCanceled() || data.size()>2*Media::MiB) {
            if (cancelled) *cancelled=progress.wasCanceled();
            curl.kill();
            curl.waitForFinished();
            return {};
        }
    }
    data+=curl.readAllStandardOutput();
    if (curl.exitStatus()!=QProcess::NormalExit || curl.exitCode() || data.size()>2*Media::MiB)
        return {};
    return QJsonDocument::fromJson(data).array();
}

inline QUrl fuscusRelease(const QJsonArray &releases,bool includePreviews)
{
    for (const auto &release : releases) {
        const auto item=release.toObject();
        if (item["draft"].toBool(true) || (!includePreviews && item["prerelease"].toBool(true))) continue;
        const QUrl url(item["html_url"].toString());
        if (validUrl(url) && url.host()=="github.com" && url.port()==-1 && !url.hasQuery() &&
            url.path().startsWith("/b1acknet/fuscus/releases/tag/") && !url.fileName().isEmpty() &&
            url.adjusted(QUrl::NormalizePathSegments)==url) return url;
    }
    return {};
}

inline QStringList shellReleases(QWidget *parent,Catalog &t)
{
    QStringList links;
    for (const auto &release : githubReleases(parent,t,false)) {
        const auto item=release.toObject();
        if (item["draft"].toBool()) continue;
        for (const auto &asset : item["assets"].toArray()) {
            const QUrl url(asset.toObject()["browser_download_url"].toString());
            const auto name=url.fileName().toLower();
            if (validUrl(url) && url.host()=="github.com" &&
                url.path().startsWith("/pbatard/UEFI-Shell/releases/download/") &&
                (name.endsWith(".iso") || name.endsWith(".efi")))
                links.append(url.toString(QUrl::FullyEncoded));
        }
    }
    return links;
}

inline bool validImage(const QString &file,bool efi)
{
    if (efi) return !Media::efiArchitecture(file).isEmpty();
    QFile iso(file);
    if (!iso.open(QIODevice::ReadOnly) || iso.size()<17*2048) return false;
    bool bea=false, nsr=false;
    for (int i=16;i<64 && qint64(i)*2048+7<=iso.size();i++) {
        if (!iso.seek(i*2048)) return false;
        auto descriptor=iso.read(7);
        if (descriptor.size()!=7) return false;
        const auto type=descriptor.mid(1,5);
        if (type=="CD001" && descriptor[0]==1) return true;
        if (type=="BEA01") bea=true;
        if (bea && (type=="NSR02" || type=="NSR03")) nsr=true;
        if (bea && nsr && type=="TEA01") return true;
    }
    return false;
}

inline QUrl windowsPage(const QString &edition,const QString &locale)
{
    const bool china=edition=="10-cn" || edition=="11-x64-cn" || edition=="11-arm64-cn";
    const QString market=china || locale.startsWith("zh-CN",Qt::CaseInsensitive)?"zh-cn":"en-us";
    QString path;
    if (edition=="11-x64" || edition=="11-x64-cn") path="windows11";
    else if (edition=="11-arm64" || edition=="11-arm64-cn") path="windows11arm64";
    else if (edition=="10" || edition=="10-cn") path="windows10ISO";
    if (path.isEmpty()) return {};
    return QUrl("https://www.microsoft.com/"+market+"/software-download/"+path);
}

inline QString choose(QWidget *parent,Catalog &t)
{
    QDialog dialog(parent);
    dialog.setWindowTitle(t("MSG_149"));
    auto layout=new QVBoxLayout(&dialog);
    auto version=new QComboBox;
    version->addItem("Windows 11 x64",windowsPage("11-x64",t.locale));
    version->addItem("Windows 11 Arm64",windowsPage("11-arm64",t.locale));
    version->addItem("Windows 10",windowsPage("10",t.locale));
    if (!t.locale.startsWith("zh-CN",Qt::CaseInsensitive)) {
        version->addItem("Windows 11 x64 (中国)",windowsPage("11-x64-cn",t.locale));
        version->addItem("Windows 11 Arm64 (中国)",windowsPage("11-arm64-cn",t.locale));
        // A market selector, not a claim that a separate China SKU exists.
        version->addItem("Windows 10 (zh-CN)",windowsPage("10-cn",t.locale));
    }
    version->addItem("UEFI Shell","https://github.com/pbatard/UEFI-Shell/releases");
    auto shell=[&] { return version->currentText()=="UEFI Shell"; };
    auto browse=new QPushButton(t("MSG_143"));
    browse->setToolTip(QCoreApplication::translate("Download","Open in the system browser"));
    auto alternate=new QToolButton;
    alternate->setText(t("IDC_SELECT"));
#ifdef FUSCUS_WEBENGINE
    alternate->setToolTip(QCoreApplication::translate("Download","Select in Fuscus"));
#endif
    auto row=new QHBoxLayout;
    row->addWidget(version,1);
    row->addWidget(browse);
    row->addWidget(alternate);
    layout->addLayout(row);
    auto link=new QLineEdit;
    link->setPlaceholderText("https://…");
    link->setClearButtonEnabled(true);
    layout->addWidget(new QLabel("URL"));
    layout->addWidget(link);
    auto hash=new QLineEdit;
    hash->setPlaceholderText("SHA-256");
    hash->setClearButtonEnabled(true);
    layout->addWidget(hash);
    auto buttons=new QDialogButtonBox(QDialogButtonBox::Ok|QDialogButtonBox::Cancel);
    auto ok=buttons->button(QDialogButtonBox::Ok);
    ok->setText(t("IDC_DOWNLOAD"));
    ok->setEnabled(false);
    buttons->button(QDialogButtonBox::Cancel)->setText(t("MSG_007"));
    layout->addWidget(buttons);
    QString browserFile;
    auto url=[&] { return QUrl(link->text().trimmed(),QUrl::StrictMode); };
    auto update=[&] {
        static const QRegularExpression sha256("^[a-fA-F0-9]{64}$");
        ok->setEnabled(validUrl(url()) && (hash->text().trimmed().isEmpty() ||
            sha256.match(hash->text().trimmed()).hasMatch()));
    };
    QObject::connect(browse,&QPushButton::clicked,&dialog,[&] {
        QDesktopServices::openUrl(version->currentData().toUrl());
    });
    QObject::connect(alternate,&QToolButton::clicked,&dialog,[&] {
        if (!shell()) {
#ifdef FUSCUS_WEBENGINE
            browserFile=selectWindowsIso(&dialog,version->currentData().toUrl(),t);
            if (!browserFile.isEmpty()) dialog.accept();
#else
            const QUrl candidate(QApplication::clipboard()->text().trimmed(),QUrl::StrictMode);
            const auto host=candidate.host();
            if (validUrl(candidate) && (host=="microsoft.com" || host.endsWith(".microsoft.com")) &&
                candidate.fileName().endsWith(".iso",Qt::CaseInsensitive))
                link->setText(candidate.toString(QUrl::FullyEncoded));
            else QDesktopServices::openUrl(version->currentData().toUrl());
#endif
            return;
        }
        const auto links=shellReleases(&dialog,t);
        if (links.isEmpty()) return;
        QStringList names;
        for (const auto &item : links) names<<QUrl(item).fileName();
        bool accepted=false;
        const auto selected=QInputDialog::getItem(&dialog,"UEFI Shell",t("MSG_044"),names,0,false,&accepted);
        const int index=names.indexOf(selected);
        if (accepted && index>=0) link->setText(links.at(index));
    });
    QObject::connect(version,&QComboBox::currentIndexChanged,&dialog,[&] {
        link->clear();
        hash->clear();
    });
    QObject::connect(link,&QLineEdit::textChanged,&dialog,update);
    QObject::connect(hash,&QLineEdit::textChanged,&dialog,update);
    QObject::connect(buttons,&QDialogButtonBox::accepted,&dialog,&QDialog::accept);
    QObject::connect(buttons,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    dialog.setMinimumWidth(480);
    if (dialog.exec()!=QDialog::Accepted) return {};
    if (!browserFile.isEmpty()) return browserFile;
    const bool efi=shell() && url().fileName().endsWith(".efi",Qt::CaseInsensitive);
    const auto suffix=efi?".efi":".iso";
    auto name=url().fileName();
    if (!name.endsWith(suffix,Qt::CaseInsensitive) || name.contains('/') || name.contains('\\'))
        name=version->currentText()+suffix;
    auto target=QFileDialog::getSaveFileName(parent,t("MSG_044"),
        QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)+"/"+name,
        efi?"UEFI (*.efi)":"ISO (*.iso)");
    if (target.isEmpty()) return {};
    if (!target.endsWith(suffix,Qt::CaseInsensitive)) target+=suffix;
    auto fail=[&](QString text) -> QString {
        QMessageBox::warning(parent,t("MSG_044"),text);
        return {};
    };
    if (QFileInfo::exists(target)) return fail(t("MSG_065"));
    QTemporaryFile temp(QFileInfo(target).absolutePath()+"/.fuscus-XXXXXX");
    if (!temp.open()) return fail(temp.errorString());
    temp.close();
    QProgressDialog progress(t("MSG_085").replace("%s",name),t("MSG_007"),0,0,parent);
    progress.setWindowModality(Qt::WindowModal);
    progress.setAutoClose(false);
    progress.setMinimumDuration(0);
    QProcess curl;
    curl.setStandardOutputFile(temp.fileName());
    curl.start(curlPath(),{"-q","--fail","--silent","--location","--globoff",
        "--proto","=https","--proto-redir","=https","--max-redirs","8","--connect-timeout","30",
        "--speed-limit","1024","--speed-time","60","--max-filesize",efi?"67108864":"34359738368",
        "--",url().toString(QUrl::FullyEncoded)});
    if (!curl.waitForStarted()) return fail(curl.errorString());
    while (!curl.waitForFinished(150) && curl.state()!=QProcess::NotRunning) {
        progress.setLabelText(t("MSG_085").replace("%s",name)+"  "+
            QLocale().formattedDataSize(QFileInfo(temp.fileName()).size()));
        QApplication::processEvents();
        if (progress.wasCanceled()) { curl.kill(); curl.waitForFinished(); return {}; }
    }
    if (curl.exitStatus()!=QProcess::NormalExit || curl.exitCode()!=0)
        return fail(t("MSG_194").replace("%s",name));
    if (!validImage(temp.fileName(),efi)) return fail(t("MSG_081"));
    auto expected=hash->text().trimmed().toLower();
    if (!expected.isEmpty()) {
        progress.setLabelText("SHA-256");
        QFile data(temp.fileName());
        if (!data.open(QIODevice::ReadOnly)) return fail(data.errorString());
        QCryptographicHash hash256(QCryptographicHash::Sha256);
        while (!data.atEnd()) {
            auto block=data.read(4*Media::MiB);
            if (block.isEmpty()) return fail(data.errorString());
            hash256.addData(block);
            QApplication::processEvents();
            if (progress.wasCanceled()) return {};
        }
        if (hash256.result().toHex()!=expected.toLatin1()) return fail(t("MSG_172"));
    }
    if (!temp.rename(target)) return fail(temp.errorString());
    temp.setAutoRemove(false);
    return target;
}
}
