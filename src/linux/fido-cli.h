// SPDX-License-Identifier: GPL-3.0-or-later
// Microsoft Software Download session flow, adapted from Pete Batard's Fido.
#pragma once
#include <QUrlQuery>
#include <QCommandLineParser>

namespace Download {
inline int windowsCli(QCoreApplication &app)
{
    QCommandLineParser cli;
    cli.setApplicationDescription("Resolve or download Windows ISOs from Microsoft.");
    cli.addHelpOption();
    cli.addPositionalArgument("release","10, 10-cn, 11-x64, 11-arm64, 11-x64-cn or 11-arm64-cn");
    cli.addOptions({
        {"show-release","Show the current release published by the Microsoft page."},
        {"version","Require the published release to match, e.g. 22H2.","release"},
        {"list-editions","List editions published by the selected Microsoft page."},
        {"edition","Edition ID from --list-editions.","id"},
        {"list-languages","List languages for the selected edition."},
        {"language","Language name or localized name from --list-languages.","name"},
        {"arch","Architecture for Windows 10 (x64 or x86).","architecture","x64"},
        {"list-architectures","List architectures for the selected language."},
        {"print-url","Print the resolved Microsoft URL."},
        {"output","Download to a new ISO file using the same session.","file"}
    });
    cli.process(app);
    if (cli.positionalArguments().size()!=1) cli.showHelp(2);
    const auto release=cli.positionalArguments().first().toLower();
    const bool ten=release=="10" || release=="10-cn";
    const bool china=release.endsWith("-cn");
    const auto locale=china?QStringLiteral("zh-cn"):QStringLiteral("en-us");
    const auto page=windowsPage(release,locale);
    if (page.isEmpty()) cli.showHelp(2);
    const QString arch=ten?cli.value("arch").toLower():release.section('-',1,1);
    if ((ten && arch!="x64" && arch!="x86") ||
        (!ten && cli.isSet("arch") && cli.value("arch").compare(arch,Qt::CaseInsensitive)!=0))
        cli.showHelp(2);
    try {
        QTemporaryDir state;
        Media::require(state.isValid(),"Cannot create download session");
        const auto cookies=state.filePath("cookies");
        auto request=[&](const QUrl &url,const QString &output=QString()) {
            const bool downloading=!output.isEmpty();
            QStringList args={"-q","--fail","--silent","--show-error","--proto","=https",
                "--connect-timeout","15","--cookie",cookies,"--cookie-jar",cookies,
                "--referer",page.toString(QUrl::FullyEncoded),"--max-filesize",
                downloading?"34359738368":"4194304"};
            if (downloading) args<<"--speed-limit"<<"1024"<<"--speed-time"<<"90"<<"--output"<<output;
            else args<<"--max-time"<<"45";
            QProcess curl;
            curl.start(curlPath(),args+QStringList{"--",url.toString(QUrl::FullyEncoded)});
            if (!curl.waitForStarted() || !curl.waitForFinished(downloading?-1:50000)) {
                if (curl.state()!=QProcess::NotRunning) { curl.kill(); curl.waitForFinished(); }
                throw QString("Microsoft request did not complete");
            }
            Media::require(curl.exitStatus()==QProcess::NormalExit && curl.exitCode()==0,
                QString::fromLocal8Bit(curl.readAllStandardError()).trimmed());
            return curl.readAllStandardOutput();
        };
        auto urlWith=[](const QString &base,const QList<QPair<QString,QString>> &values) {
            QUrl url(base);
            QUrlQuery query;
            for (const auto &[key,value] : values) query.addQueryItem(key,value);
            url.setQuery(query);
            return url;
        };

        // The current page is the source of truth for editions. In particular,
        // ARM64 China IDs can differ from the static data in upstream Fido.
        const auto html=QString::fromUtf8(request(page));
        QTextStream out(stdout);
        if (cli.isSet("show-release") || cli.isSet("version")) {
            // Only accept the version in the current release heading, never
            // a build referenced elsewhere in prerequisites or support notes.
            QString text=html;
            text.remove(QRegularExpression(R"(<(?:script|style)\b[^>]*>.*?</(?:script|style)>)",
                QRegularExpression::CaseInsensitiveOption|QRegularExpression::DotMatchesEverythingOption));
            text.replace(QRegularExpression("<[^>]*>")," ");
            text.replace("&nbsp;"," ");
            text=text.simplified();
            const QRegularExpression heading(
                QStringLiteral(R"(Windows\s+%1\s+(?:20[0-9]{2}\s+)?(?:Update|更新).{0,40}?(?:Version|版本)\s*[:：]?\s*([0-9]{2}H[12])\b)").arg(ten?10:11),
                QRegularExpression::CaseInsensitiveOption);
            const auto current=heading.match(text).captured(1).toUpper();
            Media::require(!current.isEmpty(),"Could not determine the current release from Microsoft");
            if (cli.isSet("version"))
                Media::require(current==cli.value("version").trimmed().toUpper(),
                    "Microsoft currently publishes "+current+" for "+release);
            if (cli.isSet("show-release")) {
                out<<current<<'\n';
                return 0;
            }
        }
        QMap<QString,QString> editions;
        auto options=QRegularExpression(R"re(<option\b[^>]*\bvalue\s*=\s*["']([0-9]+)["'][^>]*>\s*([^<]+))re",
            QRegularExpression::CaseInsensitiveOption).globalMatch(html);
        while (options.hasNext()) {
            const auto option=options.next();
            const auto title=option.captured(2).simplified();
            if (title.contains(ten?"Windows 10":"Windows 11",Qt::CaseInsensitive))
                editions.insert(option.captured(1),title);
        }
        Media::require(!editions.isEmpty(),"Microsoft did not publish editions on this page");
        if (cli.isSet("list-editions")) {
            for (auto it=editions.cbegin();it!=editions.cend();++it)
                out<<it.key()<<'\t'<<it.value()<<'\n';
            return 0;
        }
        auto edition=cli.value("edition");
        if (edition.isEmpty() && editions.size()==1) edition=editions.firstKey();
        Media::require(editions.contains(edition),"Select a currently published --edition from --list-editions");

        const auto session=QUuid::createUuid().toString(QUuid::WithoutBraces);
        const QString instance="560dc9f3-1aa5-4a2f-b63c-9e18f8d0e175";
        request(urlWith("https://vlscppe.microsoft.com/tags",
            {{"org_id","y6jn8c31"},{"session_id",session}}));
        const auto device=QString::fromUtf8(request(urlWith("https://ov-df.microsoft.com/mdt.js",
            {{"instanceId",instance},{"PageId","si"},{"session_id",session}})));
        const auto w=QRegularExpression(R"([?&]w=([0-9A-Fa-f]+))").match(device);
        const auto ticks=QRegularExpression(R"re(rticks="\+?([0-9]+))re").match(device);
        Media::require(w.hasMatch() && ticks.hasMatch(),"Microsoft session parameters are unavailable");
        request(urlWith("https://ov-df.microsoft.com/",{{"session_id",session},{"CustomerId",instance},
            {"PageId","si"},{"w",w.captured(1)},{"rticks",ticks.captured(1)},
            {"mdt",QString::number(QDateTime::currentMSecsSinceEpoch())}}));

        auto connector=[&](const QString &method,const QString &product,const QString &sku) {
            const auto data=request(urlWith("https://www.microsoft.com/software-download-connector/api/"+method,
                {{"profile","606624d44113"},{"productEditionId",product},{"SKU",sku},
                 {"friendlyFileName","undefined"},{"Locale",locale},{"sessionID",session}}));
            const auto response=QJsonDocument::fromJson(data).object();
            const auto errors=response.value("Errors").toArray();
            if (!errors.isEmpty())
                throw errors.first().toObject().value("Value").toString("Microsoft rejected the download session");
            Media::require(!response.isEmpty(),"Invalid Microsoft download response");
            return response;
        };

        const auto skus=connector("getskuinformationbyproductedition",edition,"undefined").value("Skus").toArray();
        Media::require(!skus.isEmpty(),"Microsoft returned no languages for this edition");
        QStringList skuIds;
        QSet<QString> languages;
        QString matchedLanguage;
        for (const auto &entry : skus) {
            const auto sku=entry.toObject();
            const auto name=sku.value("Language").toString();
            const auto localized=sku.value("LocalizedLanguage").toString();
            const auto id=sku.value("Id").toVariant().toString();
            if (name.isEmpty() || id.isEmpty()) continue;
            if (cli.isSet("list-languages") && !languages.contains(name)) out<<name<<'\t'<<localized<<'\n';
            languages.insert(name);
            if (cli.isSet("language") && !cli.value("language").isEmpty() && (name.compare(cli.value("language"),Qt::CaseInsensitive)==0 ||
                localized.compare(cli.value("language"),Qt::CaseInsensitive)==0)) {
                Media::require(matchedLanguage.isEmpty() || matchedLanguage==name,"Ambiguous Microsoft language");
                matchedLanguage=name;
                if (!skuIds.contains(id)) skuIds<<id;
            }
        }
        Media::require(!languages.isEmpty(),"No usable language SKUs were published");
        if (cli.isSet("list-languages")) return 0;
        Media::require(!skuIds.isEmpty(),"Select a --language from --list-languages");
        if (!cli.isSet("list-architectures"))
            Media::require(cli.isSet("print-url")!=cli.isSet("output"),"Choose either --print-url or --output");
        QJsonArray optionsJson;
        Media::require(skuIds.size()<=16,"Too many Microsoft SKUs for one language");
        for (const auto &id : skuIds) {
            const auto links=connector("GetProductDownloadLinksBySku","undefined",id)
                .value("ProductDownloadOptions").toArray();
            for (const auto &link : links) optionsJson.append(link);
        }
        QSet<int> listed;
        const int archId=arch=="x86"?0:arch=="x64"?1:2;
        for (const auto &entry : optionsJson) {
            const auto option=entry.toObject();
            bool validType=false;
            const int type=option.value("DownloadType").toVariant().toString().toInt(&validType);
            if (!validType || type<0 || type>2) continue;
            if (!cli.isSet("list-architectures") && type!=archId) continue;
            const QUrl url(option.value("Uri").toString(),QUrl::StrictMode);
            const auto host=url.host();
            Media::require(validUrl(url) && (host=="microsoft.com" || host.endsWith(".microsoft.com")) &&
                url.fileName().endsWith(".iso",Qt::CaseInsensitive),"Unexpected download URL from Microsoft");
            if (cli.isSet("list-architectures")) {
                const char *architectures[]={"x86","x64","arm64"};
                if (listed.contains(type)) continue;
                out<<architectures[type]<<'\n';
                listed.insert(type);
                continue;
            }
            if (cli.isSet("print-url")) {
                out<<url.toString(QUrl::FullyEncoded)<<'\n';
                return 0;
            }
            const auto target=QFileInfo(cli.value("output")).absoluteFilePath();
            Media::require(!QFileInfo::exists(target),"Destination already exists");
            QTemporaryFile tmp(QFileInfo(target).absolutePath()+"/.fuscus-XXXXXX");
            Media::require(tmp.open(),tmp.errorString());
            tmp.close();
            request(url,tmp.fileName());
            Media::require(validImage(tmp.fileName(),false),"Microsoft download is not an ISO");
            Media::require(tmp.rename(target),tmp.errorString());
            tmp.setAutoRemove(false);
            out<<target<<'\n';
            return 0;
        }
        if (!listed.isEmpty()) return 0;
        throw QString("Microsoft did not return an ISO for this architecture");
    } catch (const QString &error) {
        QTextStream(stderr)<<"Fuscus: "<<error<<"\nUse --download-windows if Microsoft requires its browser session.\n";
        return 1;
    }
}
}
