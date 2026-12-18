# <img src="res/icons/64x64/rufus.png" width="40" align="middle" alt=""> Fuscus для Linux

**[Скачать](https://github.com/b1acknet/fuscus/releases/tag/pre)** &nbsp;·&nbsp; [Запись на флешку](#запись-на-флешку) &nbsp;·&nbsp; [Сборка](#сборка-из-исходников) &nbsp;·&nbsp; [Планы](TODO.md#ru) &nbsp;·&nbsp; [English](README.md)

<img align="right" width="36%" src="screenshot.png" alt="Главное окно Fuscus с настройками загрузки и форматирования">

**Fuscus** — порт [Rufus](https://github.com/pbatard/rufus) для Linux. Программа записывает установочные образы Windows и Linux на флешки, форматирует накопители и создаёт их резервные копии. Интерфейс на Qt 6 доступен на 38 языках.

## Скачать Fuscus

Предварительный выпуск [**4.17~pre**](https://github.com/b1acknet/fuscus/releases/tag/pre). Выберите архитектуру компьютера, на котором запустите программу.

| Архитектура | Без установки | Debian |
| :--- | :---: | :---: |
| **amd64** · Intel и AMD, 64 бита | [AppImage](https://github.com/b1acknet/fuscus/releases/download/pre/Fuscus-amd64.AppImage) | [DEB](https://github.com/b1acknet/fuscus/releases/download/pre/fuscus_4.17%2Bb1ack_amd64.deb) |
| **arm64** · ARM, 64 бита | [AppImage](https://github.com/b1acknet/fuscus/releases/download/pre/Fuscus-arm64.AppImage) | [DEB](https://github.com/b1acknet/fuscus/releases/download/pre/fuscus_4.17%2Bb1ack_arm64.deb) |
| **i386** · x86, 32 бита | [AppImage](https://github.com/b1acknet/fuscus/releases/download/pre/Fuscus-i386.AppImage) | [DEB](https://github.com/b1acknet/fuscus/releases/download/pre/fuscus_4.17%2Bb1ack_i386.deb) |

В Debian архитектуру покажет `dpkg --print-architecture`.

**AppImage** запускается без установки и FUSE. Пример для amd64 из папки со скачанным файлом.

```sh
chmod +x Fuscus-amd64.AppImage
./Fuscus-amd64.AppImage
```

**Пакет DEB** установите через APT из папки загрузки.

```sh
sudo apt install "./fuscus_4.17+b1ack_$(dpkg --print-architecture).deb"
fuscus
```

Запускайте Fuscus от обычного пользователя. Перед записью на диск Fuscus запросит разрешение через `pkexec`. Для этого нужен графический агент polkit.

## Запись на флешку

> [!WARNING]
> **Запись сотрёт все данные на выбранном накопителе.** Скопируйте нужные файлы на другой диск. Там же храните исходный образ.

1. Подключите флешку, закройте открытые на ней файлы и размонтируйте её разделы.
2. В поле **Устройство** выберите флешку. Нажмите **ВЫБРАТЬ** и откройте образ.
3. Проверьте параметры. Для установочной флешки Windows выберите **Стандартная установка Windows**.
4. Нажмите **СТАРТ**. Сверьте модель, ёмкость и путь устройства в окне подтверждения. Подтвердите запись, только если всё совпадает.
5. Если появится выбор между **ISO** и **DD**, [сравните режимы](#iso-или-dd). Дождитесь окончания записи и проверки, затем безопасно извлеките флешку.

### ISO или DD

Для гибридного образа Fuscus может предложить два режима. Начните с **ISO**, если автор дистрибутива не рекомендует другой способ.

| Режим | Что окажется на флешке |
| :--- | :--- |
| **ISO** | Fuscus извлечёт файлы образа на созданный раздел. Их можно будет открыть в файловом менеджере. |
| **DD** | Fuscus скопирует образ поблочно вместе с его разметкой и проверит запись по SHA-256. Попробуйте этот режим, если после записи в режиме ISO компьютер не загружается с флешки. |

### Другие задачи

- **Linux Live с сохранением данных.** Выберите совместимый образ Debian Live или Ubuntu с Casper. Сдвиньте ползунок с нуля и укажите размер раздела для файлов. При нулевом размере изменения между сеансами не сохраняются.
- **Форматирование.** В меню **Метод загрузки** выберите **Незагрузочный**. Укажите разметку GPT или MBR и файловую систему FAT16, FAT32, NTFS, exFAT или UDF. В расширенных настройках также доступны ext2/3/4.
- **Резервная копия.** Нажмите значок сохранения рядом с устройством и укажите новый файл IMG, VHD, VHDX или FFU на другом диске.

<details>
<summary><strong>Загрузка образов и каталог Windows</strong></summary>

Нажмите стрелку рядом с **ВЫБРАТЬ** и переключитесь на **СКАЧАТЬ**. В открывшемся окне можно найти образ Windows или UEFI Shell либо вставить прямую HTTPS-ссылку на ISO. Ссылки на файлы EFI работают в режиме UEFI Shell. Чтобы проверить скачанный файл, укажите контрольную сумму SHA-256, опубликованную издателем.

Из терминала можно узнать текущий выпуск Windows 11 x64 и список редакций на сайте Microsoft. Эти команды не скачивают сам образ.

```sh
fuscus --windows-cli 11-x64 --show-release
fuscus --windows-cli 11-x64 --list-editions
```

</details>

<details>
<summary><strong>Загрузчики, образы Windows и резервные копии FFU</strong></summary>

- В меню **Метод загрузки** можно выбрать FreeDOS. Расширенные свойства диска открывают доступ к Syslinux, GRUB и UEFI:NTFS.
- Для установочных носителей Windows Fuscus умеет разбивать большой `install.wim` на части для FAT32 и загружаться с NTFS через UEFI:NTFS.
- По умолчанию Fuscus сохраняет FFU без подписи. При создании копии можно выбрать подпись PKCS#12 или оптимизацию GPT через DISM в WinPE.

</details>

<details>
<summary><strong>Горячие клавиши и обслуживание диска</strong></summary>

| Клавиши | Действие |
| :--- | :--- |
| <kbd>Ctrl</kbd> + <kbd>L</kbd> | Открыть журнал операций |
| <kbd>Ctrl</kbd> + <kbd>Alt</kbd> + <kbd>G</kbd> | Создать виртуальный диск GPT в формате IMG, VHD или VHDX |
| <kbd>Alt</kbd> + <kbd>E</kbd> | Переключить экспериментальную поддержку BIOS и UEFI для Windows на MBR |

Обнуление накопителя, сброс USB и смена типа первого раздела GPT требуют отдельного нажатия **СТАРТ** и подтверждения.

</details>

## Ограничения

- **Windows To Go** работает в экспериментальном режиме. Нужны совместимый образ Windows с WinPE и QEMU. Для UEFI также нужна прошивка OVMF или AAVMF под выбранную архитектуру.
- **ReFS** требует доверенного образа WinPE x64 с поддержкой ReFS. Форматирование может завершиться без создания файловой системы.
- **Secure Boot.** Даже если Fuscus подтвердил подпись EFI, прошивка компьютера может отклонить загрузчик.
- **BIOS на дисках 4Kn.** Загрузку через GRUB 2 и Syslinux проверяли в QEMU. Испытания на физических дисках с логическим сектором 4096 байт ещё предстоят.

[Открытые задачи и план тестирования](TODO.md#ru) · [Сообщить об ошибке](https://github.com/b1acknet/fuscus/issues)

## Сборка из исходников

Скрипт собирает пакет для текущей архитектуры Debian (amd64, arm64 или i386). Выполните команды из корня репозитория.

```sh
sudo apt install build-essential dpkg-dev debhelper pkgconf \
  qt6-base-dev qt6-base-dev-tools libarchive-dev libssl-dev libfwnt-dev linux-libc-dev
case "$(dpkg --print-architecture)" in
  amd64|arm64) sudo apt install qt6-webengine-dev ;;
esac
./dpkg-build --no-sign
sudo apt install "../fuscus_4.17+b1ack_$(dpkg --print-architecture).deb"
fuscus
```

Готовый пакет `fuscus` и отладочные символы `fuscus-dbgsym` появятся в родительской папке. Используйте интерфейс и модуль записи из одной сборки, чтобы они одинаково определяли устройство и его геометрию.

## Авторы и лицензия

Linux-порт разрабатывает и поддерживает **[B1ackOS](mailto:support@b1ack.net)**. Спасибо [Питу Батарду](https://github.com/pbatard) и всем участникам [Rufus](https://github.com/pbatard/rufus) за оригинальную программу.

<details>
<summary><strong>От автора об использовании ИИ</strong></summary>

Перенести Rufus на Linux оказалось сложнее, чем я ожидал. Логику порта мы с ChatGPT Astra 6.3 написали примерно поровну. Для тестирования я использовал DeepSeek 4.1.

Теперь я гораздо лучше понимаю, сколько труда Пит Батард вложил в эту небольшую утилиту.

</details>

[GNU GPL версии 3 или новее](LICENSE) · [Авторы и лицензии компонентов](debian/copyright) · [Сайт проекта](https://b1ack.net)
