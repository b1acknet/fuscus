// SPDX-License-Identifier: GPL-3.0-or-later
// Host Microsoft's ISO selector in an ephemeral browser profile. Microsoft
// supplies the release, edition, language, architecture and signed URL.
#pragma once
#ifdef FUSCUS_WEBENGINE
#include <QWebEngineView>
#include <QWebEnginePage>
#include <QWebEngineProfile>
#include <QWebEngineDownloadRequest>
#include <QPointer>
#include <QScreen>
#include <QStorageInfo>

namespace Download {
inline bool microsoftHost(const QUrl &url)
{
    const auto host=url.host().toLower();
    return validUrl(url) && (host=="microsoft.com" || host.endsWith(".microsoft.com"));
}

class MicrosoftDownloadPage final : public QWebEnginePage {
public:
    explicit MicrosoftDownloadPage(QWebEngineProfile *profile,QObject *parent)
        : QWebEnginePage(profile,parent) {}
protected:
    bool acceptNavigationRequest(const QUrl &url,NavigationType,bool mainFrame) override
    {
        return !mainFrame || microsoftHost(url) || url==QUrl("about:blank");
    }
    QWebEnginePage *createWindow(WebWindowType) override
    {
        return new MicrosoftDownloadPage(profile(),this);
    }
};

inline QString selectWindowsIso(QWidget *parent,const QUrl &page,Catalog &t)
{
    QDialog dialog(parent);
    TaskbarProgress taskbar(parent?parent:&dialog);
    dialog.setWindowTitle(t("IDC_DOWNLOAD")+" — Microsoft");
    const auto available=dialog.screen()->availableGeometry().size();
    dialog.resize(QSize(940,720).boundedTo(available*0.9));
    QWebEngineProfile profile;
    profile.setHttpCacheType(QWebEngineProfile::MemoryHttpCache);
    profile.setPersistentCookiesPolicy(QWebEngineProfile::NoPersistentCookies);
    const QString language=QLocale(t.locale).bcp47Name();
    if (!language.isEmpty()) profile.setHttpAcceptLanguage(language);
    QString result;
    QScopedPointer<QTemporaryDir> temporary;
    QPointer<QWebEngineDownloadRequest> active;
    bool selecting=false;
    auto *layout=new QVBoxLayout(&dialog);
    auto *view=new QWebEngineView(&dialog);
    auto *webPage=new MicrosoftDownloadPage(&profile,view);
    view->setPage(webPage);
    layout->addWidget(view);
    auto *controls=new QDialogButtonBox(QDialogButtonBox::Cancel,&dialog);
    controls->button(QDialogButtonBox::Cancel)->setText(t("MSG_007"));
    layout->addWidget(controls);
    QObject::connect(controls,&QDialogButtonBox::rejected,&dialog,&QDialog::reject);
    auto *progress=new QProgressBar(&dialog);
    QObject::connect(progress,&QProgressBar::valueChanged,&dialog,[&](int value) { taskbar.set(value); });
    progress->hide();
    layout->insertWidget(1,progress);
    QObject::connect(&profile,&QWebEngineProfile::downloadRequested,&dialog,[&](QWebEngineDownloadRequest *request) {
        const auto url=request->url();
        const auto name=QFileInfo(request->suggestedFileName()).fileName();
        if (active || selecting || !microsoftHost(url) || !name.endsWith(".iso",Qt::CaseInsensitive)) {
            request->cancel();
            return;
        }
        QScopedValueRollback<bool> choosing(selecting,true);
        QString path=QFileDialog::getSaveFileName(&dialog,t("MSG_044"),
            QStandardPaths::writableLocation(QStandardPaths::DownloadLocation)+"/"+name,"ISO (*.iso)");
        if (!path.isEmpty() && !path.endsWith(".iso",Qt::CaseInsensitive)) path+=".iso";
        if (path.isEmpty() || QFileInfo::exists(path)) { request->cancel(); return; }
        const auto directory=QFileInfo(path).absolutePath();
        const auto bytes=request->totalBytes();
        const auto free=QStorageInfo(directory).bytesAvailable();
        if (bytes>32LL*1024*1024*1024 || (bytes>0 && free>=0 && bytes>free)) {
            request->cancel();
            QMessageBox::warning(&dialog,t("MSG_044"),t("MSG_089"));
            return;
        }
        temporary.reset(new QTemporaryDir(directory+"/.fuscus-download-XXXXXX"));
        if (!temporary->isValid()) {
            request->cancel();
            QMessageBox::warning(&dialog,t("MSG_044"),temporary->errorString());
            return;
        }
        const auto pending=temporary->filePath("download.iso");
        active=request;
        request->setDownloadDirectory(temporary->path());
        request->setDownloadFileName("download.iso");
        progress->setRange(0,0);
        progress->show();
        QObject::connect(request,&QWebEngineDownloadRequest::receivedBytesChanged,&dialog,[&,request] {
            if (request->receivedBytes()>32LL*1024*1024*1024) { request->cancel(); return; }
            if (request->totalBytes()>0) {
                progress->setRange(0,100);
                progress->setValue(int(qMin(100.0,100.0*request->receivedBytes()/request->totalBytes())));
            }
        });
        QObject::connect(request,&QWebEngineDownloadRequest::stateChanged,&dialog,[&,request,pending,path] {
            const auto state=request->state();
            if (state==QWebEngineDownloadRequest::DownloadRequested ||
                state==QWebEngineDownloadRequest::DownloadInProgress) return;
            active.clear();
            taskbar.set(-1);
            progress->hide();
            if (state==QWebEngineDownloadRequest::DownloadCompleted) {
                const auto size=QFileInfo(pending).size();
                if (size>0 && size<=32LL*1024*1024*1024 &&
                    (request->totalBytes()<=0 || request->totalBytes()==size) &&
                    validImage(pending,false) && QFile::rename(pending,path)) {
                    result=path;
                    dialog.accept();
                    return;
                }
                QMessageBox::warning(&dialog,t("MSG_044"),t("MSG_081"));
            } else if (state==QWebEngineDownloadRequest::DownloadInterrupted) {
                QMessageBox::warning(&dialog,t("MSG_044"),request->interruptReasonString());
            }
            temporary.reset();
        });
        request->accept();
    });
    view->load(page);
    dialog.exec();
    if (active) {
        QObject::disconnect(active.data(),nullptr,&dialog,nullptr);
        active->cancel();
    }
    // All pages must die before their profile.
    delete view;
    return result;
}
}
#endif
