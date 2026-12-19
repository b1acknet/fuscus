// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <QDBusConnection>
#include <QDBusMessage>
#include <QGuiApplication>
#include <QPainter>
#include <QWidget>
#if QT_CONFIG(xcb)
#include <xcb/xcb.h>
#endif

// Use the desktop entry for Plasma and the actual top-level XID for Cinnamon.
// All updates run on the GUI thread, independently of window repaint events.
class TaskbarProgress {
    QWidget *window;
    QIcon original;
    int last=-1;

#if QT_CONFIG(xcb)
    static void updateX11(QWidget *window,int percent)
    {
        auto *x11=qGuiApp->nativeInterface<QNativeInterface::QX11Application>();
        if (!x11 || !window->internalWinId()) return;
        auto *connection=x11->connection();
        static const xcb_atom_t atom=[connection]() -> xcb_atom_t {
            constexpr char name[]="_NET_WM_XAPP_PROGRESS";
            auto cookie=xcb_intern_atom(connection,0,sizeof(name)-1,name);
            auto *reply=xcb_intern_atom_reply(connection,cookie,nullptr);
            if (!reply) return XCB_ATOM_NONE;
            const auto id=reply->atom;
            free(reply);
            return id;
        }();
        if (!atom) return;
        const auto id=static_cast<xcb_window_t>(window->internalWinId());
        if (percent<0) xcb_delete_property(connection,id,atom);
        else {
            const uint32_t value=percent;
            xcb_change_property(connection,XCB_PROP_MODE_REPLACE,id,atom,XCB_ATOM_CARDINAL,32,1,&value);
        }
        xcb_flush(connection);
    }
#endif

public:
    explicit TaskbarProgress(QWidget *owner) : window(owner->window()) {}
    ~TaskbarProgress() { set(-1); }
    TaskbarProgress(const TaskbarProgress &)=delete;
    TaskbarProgress &operator=(const TaskbarProgress &)=delete;

    void set(int percent)
    {
        percent=qBound(-1,percent,100);
        if (last==percent) return;
        if (last<0) original=window->windowIcon();
        last=percent;
        auto signal=QDBusMessage::createSignal("/com/canonical/unity/launcherentry",
            "com.canonical.Unity.LauncherEntry","Update");
        signal<<QStringLiteral("application://fuscus.desktop")
              <<QVariantMap{{"progress",qMax(0,percent)/100.0},{"progress-visible",percent>=0}};
        QDBusConnection::sessionBus().send(signal);
#if QT_CONFIG(xcb)
        updateX11(window,percent);
#endif
        // Panels using the window icon can show progress even for an
        // unregistered portable application without a desktop entry.
        if (percent<0) {
            window->setWindowIcon(original);
            return;
        }
        QPixmap icon=original.pixmap(64,64);
        if (icon.isNull()) return;
        QPainter painter(&icon);
        painter.scale(icon.width()/icon.devicePixelRatio()/64,icon.height()/icon.devicePixelRatio()/64);
        painter.fillRect(0,48,64,16,QColor(20,24,29));
        painter.fillRect(3,51,58,10,QColor(104,112,120));
        painter.fillRect(3,51,qRound(58*percent/100.0),10,QColor(73,225,135));
        painter.end();
        window->setWindowIcon(QIcon(icon));
    }
};
