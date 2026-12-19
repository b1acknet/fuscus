# Fuscus TODO

[English](#en) · [Русский](#ru)

<a id="en"></a>
## English

### Verified on 19 December 2026 · 4.17+b1ack+2026.12.19

- [x] **Image selection and shortcuts.** The Qt smoke test selected three local ISOs by dropping them on the window. It checked Alt+A through Alt+Z registration, Russian and Latin key dispatch, read-only device rows, progress modes and writer arguments. The [shortcut table](README.md#write-a-usb-drive) covers Linux equivalents.
- [x] **EFI diagnostics.** Fuscus recognized EFI boot files in all three images. The local trust check reported expired certificates for B1ackOS 2026.12.16 amd64 and Windows 11. For RED OS 8 (20260716), the signer certificate expires on 20 March 2029, but the issuer was unavailable locally. No loader in these tests triggered a revocation warning.
- [x] **Secure Boot from a virtual USB drive.** Fuscus prepared a 2.75 GiB GPT/FAT32 disk from B1ackOS 2026.12.16 amd64 using staged ISO extraction. Both EFI loaders matched the original SHA-256 digests. QEMU 11.1.4 booted the installer twice from USB alone, each time with a fresh OVMF 2026.11 Microsoft key store. Linux 6.12.117+deb13-amd64 reported `Secure boot enabled`, enabled kernel lockdown and started `/init`. The certificate expiry diagnostics did not prevent these boots.
- [ ] Repeat on physical USB drives and other firmware and DBX versions. Test the Live entry, Windows and RED OS separately.

### Development

- [ ] **ReFS** — Diagnose why WinPE boots without reporting completion or writing a ReFS header. Capture DiskPart errors, verify both GPT copies and the volume header before writing to USB, and handle cancellation and cleanup.
- [ ] **Disk management** — Share device discovery, geometry, partition validation and mount handling across write modes. Handle partition rescans, device replacement, conflicting signatures, automount races and recovery after cancellation.
- [ ] **USB and virtual devices** — Detect controller capabilities, report USB speed and device identity, and support safe ejection and port power cycling where available. Protect other interfaces and LUNs. Extend read-only discovery to safe write workflows for eligible virtual and removable devices. Exclude system disks and disks holding the source image.
- [ ] **Windows To Go and Setup** — Handle unusual WIM, ESD and split SWM sets, edition selection, offline registry changes, SanPolicy and unattended setup. Check DISM and BCDBoot capabilities, BCD creation, CA 2023 boot files and error recovery across WinPE versions.
- [ ] **Secure Boot** — Reconcile the B1ackOS boot result with local certificate diagnostics. Distinguish firmware trust from shim, embedded keys and MOK. Cover nested signatures, timestamp binding, certificate expiry and revocation, SBAT and SVN.
- [ ] **BIOS and 4Kn** — Investigate Windows BIOS, FreeDOS, MS-DOS and GRUB4DOS with 4096-byte logical sectors. Adapt MBR, PBR and SBR code where possible. Keep unsupported combinations disabled until the loader and firmware can address the disk correctly.
- [ ] **ISO and persistence** — Handle unusual ISO9660, UDF, Rock Ridge, Joliet, El Torito and nested EFI layouts, links, GRUB menus and Syslinux modules. Extend Casper initramfs and label detection. Reduce full-disk staging for direct ISO, NTFS and persistent writes.
- [ ] **FFU** — Cover OEM metadata, multiple stores, partial updates, compressed blocks, end-relative addressing and partition resizing. Verify signed catalogs against the exact hash table and data coverage.
- [ ] **Interface and downloads** — Verify desktop shortcuts on KDE, GNOME, Xfce and Cinnamon. Test direct and staged formatting on USB. Check language, edition, architecture and regional choices against actual Microsoft downloads.

### Verification

- [x] Test physical USB writes, unplugging, cancellation, reset, GPT type changes, bad blocks and post-write verification. Check formatting and booting on 512, 512e and native 4Kn devices.
- [ ] Boot Windows Setup and Windows To Go on supported BIOS and UEFI targets. Verify offline registry changes, internal disk isolation and ReFS with real WinPE media.
- [ ] Boot a full Ubuntu Live image twice and verify that saved files survive. Check known revoked EFI samples.
- [ ] Test real signed and compressed OEM FFU images, corrupted inputs and restoration to disks of different sizes.
- [ ] Run the arm64 AppImage on ARM hardware. Check DEB installation and the full AppImage workflow on all three architectures, including polkit, bundled tools, writing, cancellation and cleanup. Check high DPI, long translations and keyboard layouts.

<a id="ru"></a>
## Русский

### Проверено 19 декабря 2026 года · 4.17+b1ack+2026.12.19

- [x] **Выбор образа и клавиши.** Тест Qt выбрал три локальных ISO перетаскиванием. Проверены регистрация Alt+A…Z, обработка клавиш на русской и латинской раскладках, строки устройств только для просмотра, режимы прогресса и параметры модуля записи. Аналоги для Linux перечислены в [таблице сочетаний](README_ru.md#запись-на-флешку).
- [x] **Диагностика EFI.** Fuscus нашёл загрузчики во всех трёх образах. Локальная проверка выявила истёкшие сертификаты у B1ackOS 2026.12.16 amd64 и Windows 11. У РЕД ОС 8 (20260716) сертификат подписанта действует до 20 марта 2029 года, но локально не найден издатель. Предупреждений об отзыве загрузчиков в этих тестах не было.
- [x] **Secure Boot с виртуальной флешки.** Fuscus подготовил диск GPT/FAT32 размером 2,75 ГиБ из B1ackOS 2026.12.16 amd64 в режиме ISO с предварительной подготовкой образа. SHA-256 обоих EFI-загрузчиков совпали с оригиналами. Установщик дважды загрузился в QEMU 11.1.4 только с USB. Для каждого запуска использовалась новая копия хранилища ключей Microsoft из OVMF 2026.11. Ядро Linux 6.12.117+deb13-amd64 сообщило `Secure boot enabled`, включило защиту ядра и запустило `/init`. Предупреждения о сроках сертификатов не помешали этим загрузкам.
- [ ] Повторить на физической флешке и других версиях прошивки и DBX. Отдельно проверить пункт Live, Windows и РЕД ОС.

### Разработка

- [ ] **ReFS** — Выяснить, почему WinPE загружается, но не подтверждает завершение операции и не создаёт заголовок ReFS. Собирать ошибки DiskPart, проверять обе копии GPT и заголовок тома до записи на USB. Доработать отмену и очистку.
- [ ] **Управление дисками** — Объединить определение устройств, расчёт геометрии, проверку разделов и управление монтированием для разных режимов записи. Обработать перечитывание разметки, подмену устройства, конфликтующие сигнатуры, автомонтирование и восстановление после отмены.
- [ ] **USB и виртуальные устройства** — Определять возможности контроллера, скорость и идентификаторы USB. Доделать безопасное извлечение и отключение питания порта, где оно поддерживается. Защитить соседние интерфейсы и LUN. Добавить безопасную запись на подходящие виртуальные и съёмные устройства, которые пока доступны только для просмотра. Исключить системные диски и носители с исходным образом.
- [ ] **Windows To Go и установка Windows** — Доработать нестандартные WIM, ESD и наборы SWM, выбор редакции, изменения автономного реестра, SanPolicy и автоматическую установку. Учитывать возможности DISM и BCDBoot, создание BCD, загрузчики CA 2023 и обработку ошибок в разных версиях WinPE.
- [ ] **Secure Boot** — Объяснить расхождение между загрузкой B1ackOS и локальной диагностикой сертификатов. Различать доверие прошивки, shim, встроенных ключей и MOK. Проверить вложенные подписи, привязку штампов времени, сроки действия и отзыв сертификатов, SBAT и SVN.
- [ ] **BIOS и 4Kn** — Исследовать загрузку Windows BIOS, FreeDOS, MS-DOS и GRUB4DOS с логическими секторами 4096 байт. Адаптировать MBR, PBR и SBR там, где это возможно. Сохранить ограничения для несовместимых загрузчиков и прошивок.
- [ ] **ISO и сохранение данных Live** — Доработать нестандартные ISO9660, UDF, Rock Ridge, Joliet, El Torito, вложенные EFI-образы, ссылки, меню GRUB и модули Syslinux. Расширить распознавание initramfs и меток Casper. Сократить создание полных временных образов при прямой записи ISO, NTFS и Live с сохранением данных.
- [ ] **FFU** — Доработать метаданные OEM, несколько хранилищ, частичные обновления, сжатые блоки, адресацию от конца диска и изменение размеров разделов. Проверять соответствие подписи каталога точной таблице хешей и покрытие записываемых данных.
- [ ] **Интерфейс и загрузка образов** — Проверить горячие клавиши в KDE, GNOME, Xfce и Cinnamon. Сравнить прямое форматирование USB и подготовку временного образа. Сверять языки, редакции, архитектуры и региональные варианты с доступными загрузками Microsoft.

### Проверки

- [x] Проверить запись на физический USB, отключение, отмену, сброс, смену типа GPT-раздела, повреждённые блоки и проверку после записи. Проверить форматирование и загрузку на устройствах 512, 512e и 4Kn.
- [ ] Загрузить Windows Setup и Windows To Go в поддерживаемых режимах BIOS и UEFI. Проверить автономный реестр, изоляцию внутренних дисков и форматирование ReFS с настоящим WinPE.
- [ ] Дважды загрузить полноценный Ubuntu Live и проверить сохранность файлов. Проверить распознавание заведомо отозванных EFI-файлов.
- [ ] Проверить реальные подписанные и сжатые OEM-образы FFU, повреждённые файлы и восстановление на диски разных размеров.
- [ ] Запустить arm64 AppImage на ARM. Проверить установку DEB и полный цикл работы AppImage на всех трёх архитектурах, включая polkit, встроенные утилиты, запись, отмену и очистку. Проверить масштабирование, длинные переводы и раскладки клавиатуры.
