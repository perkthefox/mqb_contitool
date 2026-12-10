# Техническая документация ContiTool / Technical Reference (`docs/`)

В этом каталоге собрано инженерное описание архитектуры **ContiTool**, транспортного уровня адаптеров, прозрачного CAN-моста через шлюз `19 J533` и побайтовых механизмов чтения, записи, диагностики и восстановления всех поддерживаемых модулей платформы **VAG MQB**:
- **`19 Gateway J533`** (`Continental 3Q0 907 530 xx`, `Renesas RH850/F1L`)
- **`17 FPK_E / Virtual Cockpit`** (`Continental RH850/D1L`)
- **`17 Kombi VDD`** (`Continental V850E2/Dx4 uPD70F3526`)
- **`09 BCM / J519`** (`Continental MPC5607B`)
- **`13 ACC Radar / J428`** (`Bosch MRRevo14F Gen1 MPC5674K`, `MRRevo14F Gen2 MPC5675K` и `Continental ARS4B S32R274`)
- **`2B ELV / J764`** (`Continental 3Q0/5Q0 905 861 xx`, `NXP S12Z / MC9S12ZVL`)

This directory contains concrete, byte-accurate engineering documentation for **ContiTool**'s architecture, CAN/VCI transport adapters, the transparent `19 J533` CAN RAM-bridge, and the memory layouts, read/write protocols, diagnostics, and recovery workflows of every supported **VAG MQB** ECU:
- **`19 Gateway J533`** (`Continental 3Q0 907 530 xx`, `Renesas RH850/F1L`)
- **`17 FPK_E / Virtual Cockpit`** (`Continental RH850/D1L`)
- **`17 Kombi VDD`** (`Continental V850E2/Dx4 uPD70F3526`)
- **`09 BCM / J519`** (`Continental MPC5607B`)
- **`13 ACC Radar / J428`** (`Bosch MRRevo14F Gen1 MPC5674K`, `MRRevo14F Gen2 MPC5675K` & `Continental ARS4B S32R274`)
- **`2B ELV / J764`** (`Continental 3Q0/5Q0 905 861 xx`, `NXP S12Z / MC9S12ZVL`)

> [!WARNING]
> **Примечание при работе с ИИ-ассистентами (Claude Code и др.) / Note on AI Coding Agents:**
> Документы в папке `docs/` содержат низкоуровневое описание работы загрузчиков, контроллеров флеш-памяти `FACI` / `C90FL`, криптомодуля `ICUS0` и диагностических кадров `UDS / CAN / XCP`. Автоматические фильтры безопасности ИИ-агентов могут ошибочно сработать при попытке прочитать всю папку целиком. Не просите ИИ-агентов читать `docs/` полностью — при необходимости указывайте только конкретный раздел нужного файла.
>
> Because `docs/` describes low-level bootloader internals, `FACI` / `C90FL` flash controllers, `ICUS0` key loading, and raw `UDS / CAN / XCP` frames, asking AI coding assistants to read `docs/` in full may trigger false-positive automated safety filters. Avoid asking AI agents to read the entire `docs/` folder; point them only to a specific section when needed.

---

## Разделы на русском языке (RU)

### Общая архитектура и транспорт
1. **[Архитектура ContiTool, адаптеры CAN/VCI и RAM-мост `J533` (`architecture-and-transports.md`)](architecture-and-transports.md)**
   - Слоистая структура репозитория (`core/`, `can/`, `cli/`, `gui/`, `sessions.py`, `progress.py`, `i18n.py`) и разделение чистых алгоритмов от живых CAN-операций.
   - Поддерживаемые адаптеры (`slcan`, `gs_usb` / `CANable`, `PCAN`, `SocketCAN`, `J2534 PassThru`, `ISO 22900-2 D-PDU` / `VAS 6154` / `VNCI`), аппаратный и программный `ISO-TP`, диагностика ошибок `TRANSPORT_ERRORS` vs `UdsNegativeResponse`.
   - Устройство прозрачного **RAM-моста `19 J533`** (`src/contitool/can/bridge.py`): подшины `ch0` (Komfort), `ch1` (Extended/ADAS), `ch2` (Antrieb), `ch3` (Infotainment), аппаратная фильтрация `GAFL`, буферы `RSCAN`, безопасная остановка и автовосстановление.
   - Сводная матрица всех 6 модулей: MCU, шина, режим чтения/записи и потребность в RAM-мосте.

### Шлюз `19 Gateway J533` (`Continental RH850/F1L`)
2. **[Чтение и запись шлюза J533 по шине Diagnosis CAN (`can-read-write.md`)](can-read-write.md)**
   - Подключение к `T20` (`Pin 19 = Diag CAN-H`, `Pin 9 = Diag CAN-L`, `120 Ом`, `500 кбит/с`), идентификаторы `0x710/0x77A` и `0x6F0/0x6F1`, карта памяти `RH850/F1L` и отличие поддерживаемых `3Q0` Continental от `5Q0` и `Lear`.
   - Вход в заводской `CAN RAM-Loader` (`0x0100120E`), разбор проблемы ненулевого серийника в `F15B`, защита от `7F 27 37` и лечение `can_cure_fbl_fingerprint`.
   - Пакетное чтение `FED_READER` (`~61 с` полный `Cflash`), `DataFlash` с `FACI Blank Check` (`DFLASH_READER_STUB`), нативная дифференциальная запись `Uflash` / `DataFlash` / `CodeFlash` и штатная прошивка `FD_0DATA` + восстановление из `FBL`.
3. **[Защита компонентов `KSCHUTZ` (`#MoLaLi`) и протоколы CAN/UDS (`component-protection.md`)](component-protection.md)**
   - Архитектура `KSCHUTZ` и аппаратного модуля `ICUS0`, 12 ведомых банков, мастер-ключ `GFA` (`0xDA00`) и 16-байтный ключ `K3` (`IKA`).
   - 38-байтный гибридный трамплин `CodeFlash` (`0x0016FF80`), обход маски внешней `ST M95640`, полная карта `DataFlash.bin` (`64 КБ`), рукопожатие `80 01 → C0 01 → 80 02 → C0 02` (`AES-128-ECB`) и привязка ведомых ЭБУ (`2E 00 BE → 2E 00 BD`).
4. **[Инженерный режим, сервисные протоколы и криптография `RSA-1024` / `SWaP` / `ODX` (`engineering-and-swap.md`)](engineering-and-swap.md)**
   - Патчинг `Feature 0x80/0x81/0x83`, сессии `10 40` / `10 4F`, `SecurityAccess Level 3` (`20103` и `0xCAFFE012`), `ASAM CCP v2.1`, заливка параметрии `ZDC` с поблочным `02EF` и пошаговая активация `SWaP` в `DataFlash`.
   - Генерация ключей `RSA-1024 (e = 3)`, синхронная замена в `CodeFlash` + `DataFlash NvM 0x7C`, выпуск 171-байтных сертификатов `VAG SWaP FSC v2` (`RIPEMD-160`) и подпись прошивок `ODX` (`SHA-1`).

### Приборные панели `17 FPK_E` и `17 Kombi VDD`
5. **[Цифровая приборная панель `17 FPK_E / Virtual Cockpit` (`fpke-virtual-cockpit.md`)](fpke-virtual-cockpit.md)**
   - Платформа `Continental RH850/D1L` (`CFLASH 2 МиБ`, `BFLASH 96 КиБ`, `UFLASH 32 КиБ`, `DFLASH 64 КиБ`, `Extra Area 256 Б`), 12 подтверждённых профилей ПО (`83a`, `5400`, `5320`, `4320`, `4193`, `1703`, `1701`, `1711`, `1691`, `1651`, `0640`, `0510`).
   - Постоянная сессия `FpkeCanLink`, общий счётчик `0x3C0` (`CRC8H2F`), быстрое потоковое чтение `RSCAN0` (`0x6F1`, ~`26 КБ/с`), детерминированный дамп `DataFlash` через `FACI Blank Check (0x71)`, дифференциальная запись 64-байтных блоков (`FPKE_SLOW_ADAPTER_MAX_BLOCKS = 128`) и сброс `SWRESA`.
   - Парсер `EEL T01`, перенос `A → B` (8 партнёров `WFS5`, `K_ffb`, голосование пробега), работа с катушкой ключей (`S0/S1`, `2E 02E1`, `2E 02F7`) и `BOLO / RSA / ODX`.
6. **[Приборная панель `17 Kombi VDD` (`kombi-vdd.md`)](kombi-vdd.md)**
   - Платформа `Continental V850E2/Dx4` (`uPD70F3526`), `32 КиБ` физической `DataFlash` и `64 КиБ` чередующийся формат программаторов, профили `0310`, `0312`, `2210`, `2220`.
   - Чистый 11-битный `UDS` (`0x714/0x77E` — работает напрямую и через штатный `J533` без моста): 4-шаговая сессия `SL 7`, чтение `DataFlash` и всех записей `EEL` (классический и `T05`), запись с временным режимом, перезагрузка `NvM`, перенос `A → B` и катушка ключей.

### Кузовные и ADAS-модули (`09 BCM`, `13 ACC Radar`, `2B ELV`)
7. **[Блок бортовой сети `09 BCM / J519` (`bcm-mqb.md`)](bcm-mqb.md)**
   - Платформа `Continental MPC5607B` на Komfort CAN (`ch0`), 7 профилей ПО (`ea_0511`, `dg_0312`, `dd_0273`, `bq_0212`, `bl_0175`, `ac_0137`, `s_0112`), автоматический RAM-мост `J533` с `GAFL`-фильтром `BCM_BRIDGE_RX_FILTER`.
   - Чтение `GFA` / `IKA` / `K_ffb` через `XCP`, запись ключей CP (`2E 00BE` / `2E 00BD`), адаптация радиоключей `FFB` по 29-битному каналу `WFS Ch 3` (`0x17F8140E / 0x17FA0E14`) и сохранение отчётов сессии.
8. **[Радар адаптивного круиз-контроля `13 ACC Radar / J428` (`mrr-acc-radar.md`)](mrr-acc-radar.md)**
   - Платформы **Bosch MRRevo14F Gen1 (`3Q0`, `MPC5674K`, 4 профиля)** и **MRRevo14F (`5Q0`/`3QF`, `MPC5675K`, 17 профилей)** на Extended CAN (`ch2`), карта `C90FL` + `DFLASH0`, канал `XCP` (`0x1BFEBA00/01`) и его открытие.
   - Быстрое чтение `0x77E` (~`25 КиБ/с`) с изоляцией Harvard L1 I-cache, `xcp_configure_sram_exec`, потоковая запись RAM с EABI-стеком `0x40` Б и сторожевым таймером Bosch SBC по `DSPI2`, пассивное ожидание при обрыве потока (`_quiesce_aborted_sram_stream`), встроенный драйвер `DB_99ERASEROUTI` и пост-верификация.
   - Отключение/восстановление CP (7 точек `CFLASH` + живой сброс счётчика через KS), активация `SWaP / FSC` (Gen 1 `9` точек, Gen 2 `22` точки + автолечение `legacy_3c01`) и чисто-UDS прошивка `.frf`/`.odx` через `FBLv` с быстрым захватом окна `10 02` в режиме восстановления.
9. **[Блокиратор рулевой колонки `2B ELV / J764` (`elv-steering-lock.md`)](elv-steering-lock.md)**
   - Платформа `Continental NXP S12Z / MC9S12ZVL` (`3Q0/5Q0 905 861 xx`) на Komfort CAN (`ch0`), чистый 11-битный `UDS` (`0x76B / 0x7D5`, без RAM-моста).
   - Устройство 2-КиБ `EEPROM` (`0x100000..0x1007FF`), проверка `CRC-16/CCITT`, чтение и перенос данных блока (`A → B`), работа с `ESCL`, перевод в чистое состояние и организация кода.

---

## English Documentation (EN)

### Architecture & Transport Layer
1. **[ContiTool Architecture, CAN/VCI Adapters & `J533` RAM Bridge (`architecture-and-transports.en.md`)](architecture-and-transports.en.md)**
   - Layered codebase layout (`core/`, `can/`, `cli/`, `gui/`, `sessions.py`, `progress.py`, `i18n.py`) keeping pure binary/crypto algorithms isolated from live CAN workflows.
   - Supported CAN/VCI backends (`slcan`, `gs_usb` / `CANable`, `PCAN`, `SocketCAN`, `J2534 PassThru`, `ISO 22900-2 D-PDU` / `VAS 6154` / `VNCI`), hardware vs. software `ISO-TP`, and `TRANSPORT_ERRORS` vs. `UdsNegativeResponse` separation.
   - Transparent **`19 J533` CAN RAM-Bridge** (`src/contitool/can/bridge.py`): sub-bus routing (`ch0` Komfort, `ch1` Extended/ADAS, `ch2` Antrieb, `ch3` Infotainment), hardware `GAFL` filtering, `RSCAN` buffers, and safe teardown.
   - Summary comparison matrix of all 6 supported MQB modules.

### `19 Gateway J533` (`Continental RH850/F1L`)
2. **[Live Diagnosis CAN Read & Write Mechanism on J533 (`can-read-write.en.md`)](can-read-write.en.md)**
   - Bench wiring on `J533 T20` (`Pin 19 = Diag CAN-H`, `Pin 9 = Diag CAN-L`, `120 Ω`, `500 kbit/s`), CAN IDs `0x710/0x77A` & `0x6F0/0x6F1`, `RH850/F1L` memory map, and supported `3Q0` Continental vs. unsupported `5Q0` & `Lear` platforms.
   - Entering the factory Stage-2 `CAN RAM-Loader` (`0x0100120E`), root cause of Stage-1 silence from non-zero `F15B` serials, `7F 27 37` lockout prevention, and `can_cure_fbl_fingerprint`.
   - Watchdog-fed `FED_READER` (`~61 s` full `Cflash`), `FACI Blank Check` `DataFlash` reader, native RAM `FACI` writers (`Uflash`, differential `DataFlash`, `CodeFlash`), plus standard UDS `FD_0DATA` flashing and stuck-in-`FBL` recovery.
3. **[Component Protection (`KSCHUTZ` `#MoLaLi`) & CAN/UDS Protocols (`component-protection.en.md`)](component-protection.en.md)**
   - `KSCHUTZ` & hardware `ICUS0` architecture, 12 slave banks, Master Key `GFA` (`0xDA00`), and Slave `K3` (`IKA`) provenance.
   - 38-byte `CodeFlash` hybrid trampoline (`0x0016FF80`), external `ST M95640` SPI EEPROM mask bypass, 64 KB `DataFlash.bin` map, 4-frame `80 01 -> C0 01 -> 80 02 -> C0 02` `AES-128-ECB` handshake, and slave UDS key pairing (`2E 00 BE -> 2E 00 BD`).
4. **[Engineering Mode, Service Protocols & `RSA-1024` / `SWaP` / `ODX` Cryptography (`engineering-and-swap.en.md`)](engineering-and-swap.en.md)**
   - `Feature 0x80/0x81/0x83`, `ASAM CCP` filter & `0x0000A167` patch sites, `10 40`/`10 4F` UDS sessions, `SecurityAccess Level 3` (`20103` & `0xCAFFE012`), `ASAM CCP v2.1`, full-block `ZDC` dataset upload with per-block `02EF`, and guided `SWaP` activation.
   - `RSA-1024 (e = 3)` keygen, synchronized `CodeFlash` + `DataFlash NvM 0x7C` modulus replacement, 171-byte `VAG SWaP FSC v2` (`RIPEMD-160`) certificates, and `ODX` `<FW-SIGNATURE>` (`SHA-1`) signing.

### Instrument Clusters `17 FPK_E` & `17 Kombi VDD`
5. **[Digital Instrument Cluster `17 FPK_E / Virtual Cockpit` (`fpke-virtual-cockpit.en.md`)](fpke-virtual-cockpit.en.md)**
   - `Continental RH850/D1L` (`CFLASH 2 MiB`, `BFLASH 96 KiB`, `UFLASH 32 KiB`, `DFLASH 64 KiB`, `Extra Area 256 B`), 12 verified firmware profiles (`83a`, `5400`, `5320`, `4320`, `4193`, `1703`, `1701`, `1711`, `1691`, `1651`, `0640`, `0510`).
   - Persistent `FpkeCanLink` session, shared `0x3C0` (`CRC8H2F`) counter, fast `RSCAN0` streaming (`0x6F1`, ~`26 KB/s`), deterministic `DataFlash` readout via `FACI Blank Check (0x71)`, differential 64 B block writing (`FPKE_SLOW_ADAPTER_MAX_BLOCKS = 128`), and `SWRESA` reset.
   - `EEL T01` pool engine, `A -> B` replacement transfer (8 `WFS5` partners, `K_ffb`, majority-voted distance counter), bench-coil transponder workflow (`S0/S1`, `2E 02E1`, `2E 02F7`), and `BOLO / RSA / ODX`.
6. **[Instrument Cluster `17 Kombi VDD` (`kombi-vdd.en.md`)](kombi-vdd.en.md)**
   - `Continental V850E2/Dx4` (`uPD70F3526`), `32 KiB` physical `DataFlash` & `64 KiB` programmer interleaved format, profiles `0310`, `0312`, `2210`, `2220`.
   - Pure 11-bit `UDS` (`0x714/0x77E` — direct or behind stock `J533` without bridge): 4-step `SL 7` session, physical `DataFlash` + full `EEL` readout (classic & `T05`), guarded updates, `NvM` block reload, `A -> B` migration, and bench-coil workflow.

### Body & ADAS ECUs (`09 BCM`, `13 ACC Radar`, `2B ELV`)
7. **[Body Control Module `09 BCM / J519` (`bcm-mqb.en.md`)](bcm-mqb.en.md)**
   - `Continental MPC5607B` on Komfort CAN (`ch0`), 7 firmware profiles (`ea_0511`, `dg_0312`, `dd_0273`, `bq_0212`, `bl_0175`, `ac_0137`, `s_0112`), automatic `J533` RAM-bridge with `BCM_BRIDGE_RX_FILTER`.
   - `GFA` / `IKA` / `K_ffb` readout over `XCP`, UDS CP key writing (`2E 00BE` / `2E 00BD`), `FFB` remote pairing over 29-bit `WFS Ch 3` (`0x17F8140E / 0x17FA0E14`), and automatic session artifacts.
8. **[Adaptive Cruise Control Radar `13 ACC Radar / J428` (`mrr-acc-radar.en.md`)](mrr-acc-radar.en.md)**
   - **Bosch MRRevo14F Gen1 (`3Q0`, `MPC5674K`, 4 profiles)** & **MRRevo14F (`5Q0`/`3QF`, `MPC5675K`, 17 profiles)** on Extended CAN (`ch2`), `C90FL` + `DFLASH0` map, `XCP` (`0x1BFEBA00/01`) gate unlock.
   - Fast `0x77E` readout (~`25 KiB/s`) with Harvard L1 I-cache isolation, `xcp_configure_sram_exec`, fast RAM streaming with PowerPC EABI `0x40` B stack frame & Bosch SBC `DSPI2` watchdog service, passive abort quiesce (`_quiesce_aborted_sram_stream`), embedded `DB_99ERASEROUTI` sector driver, and post-flash verification.
   - CP deactivation/restore (7 `CFLASH` sites + live KS counter reset), `SWaP / FSC` activation (Gen 1 `9` sites, Gen 2 `22` sites + `legacy_3c01` auto-healing), and pure-UDS `.frf`/`.odx` flashing via `FBLv` with rapid `10 02` boot-window catch in recovery mode.
9. **[Electronic Steering Column Lock `2B ELV / J764` (`elv-steering-lock.en.md`)](elv-steering-lock.en.md)**
   - `Continental NXP S12Z / MC9S12ZVL` (`3Q0/5Q0 905 861 xx`) on Komfort CAN (`ch0`), pure 11-bit `UDS` (`0x76B / 0x7D5`, no bridge needed).
   - `2 KiB` `EEPROM` (`0x100000..0x1007FF`) layout, `CRC-16/CCITT` verification, readout, `A -> B` replacement transfer, `ESCL` handling, virginization, and code structure.
