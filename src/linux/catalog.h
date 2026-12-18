// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once
#include <QtCore>
struct Catalog {
    QMap<QString,QString> languages;
    QHash<QString,QHash<QString,QString>> texts;
    QString locale;
    Catalog() {
        QFile file(":/fuscus.loc");
        if (!file.open(QIODevice::ReadOnly)) qFatal("Missing catalog");
        QTextStream in(&file);
        QString language, key;
        while (!in.atEnd()) {
            auto line=in.readLine().trimmed();
            if (line.startsWith("l \"")) {
                language=line.section('"',1,1);
                languages[language]=line.section('"',3,3);
                key.clear();
            } else if (line.startsWith("t ") || line.startsWith('"')) {
                if (line.startsWith("t ")) {
                    key=line.section(' ',1,1);
                    texts[language][key].clear();
                }
                if (key.isEmpty()) continue;
                auto value=line.mid(line.indexOf('"')+1);
                value.truncate(value.lastIndexOf('"'));
                texts[language][key]+=value.replace("\\n","\n").replace("\\\"","\"");
            }
        }
        locale=QSettings().value("locale",QLocale::system().bcp47Name()).toString();
        if (!languages.contains(locale)) {
            auto prefix=locale.left(2);
            locale="en-US";
            for (const auto &id : languages.keys()) if (id.startsWith(prefix+"-")) { locale=id; break; }
        }
    }
    QString operator()(QString key) const {
        QString result=texts.value(locale).value(key);
        return result.isEmpty() ? texts.value("en-US").value(key,key) : result;
    }
};
