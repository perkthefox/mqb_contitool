# Архитектура ContiTool, CAN-транспорты, сканер шины и RAM-мост J533

[![Read in English](https://img.shields.io/badge/lang-English-blue)](architecture-and-transports.en.md) • [К оглавлению `docs/`](README.md)

В этом документе описано, как устроен проект **ContiTool (`2.3.x`)** на уровне архитектуры кода, как работают все поддерживаемые CAN-адаптеры, зачем и как реализован прозрачный RAM-мост в шлюзе **`19 J533`**, как сканер шины (`can_scan_bus`) обнаруживает и классифицирует все шесть поддерживаемых ЭБУ MQB, а также как организованы хранение дампов, защита секретов и отчёты об ошибках.

---

## 1. Четырёхслойная архитектура кода

Весь код в `src/contitool/` строго разделён на четыре независимых слоя:

```mermaid
flowchart TD
    GUI["GUI (src/contitool/gui/) · PySide6"] --> CAN["Live CAN & Protocols (src/contitool/can/)"]
    CLI["CLI (src/contitool/cli/main.py) · argparse"] --> CAN
    GUI --> CORE["Offline Core (src/contitool/core/) · pure Python"]
    CLI --> CORE
    CAN --> CORE
    CAN --> INFRA["Infrastructure: progress.py · storage.py · i18n.py"]
    GUI --> INFRA
    GUI --> REPORT["report.py · updates.py"]
```

| Слой | Каталог / файлы | Ответственность и границы зависимостей |
| :--- | :--- | :--- |
| **Offline Core** | `src/contitool/core/` | Чистая детерминированная логика: парсеры дампов, криптография, CRC/хеши, профили прошивок, бинарные патчи, генератор/парсер параметрии `ZDC`/ODIS XML, распаковка `FRF`, таблицы DTC. **Ноль CAN-ввода/вывода и ноль импортов Qt.** |
| **Live Bus & Protocols** | `src/contitool/can/` | Транспорты адаптеров (`ports.py`, `transport.py`, `canhacker.py`, `j2534.py`, `dpdu.py`), ассемблер и RAM-апплеты RH850 (`hw_applets.py`, `payloads.py`), прозрачный CAN-мост `J533` (`bridge.py`), сканер шины (`ecus.py`) и рабочие сценарии всех ЭБУ (`workflows.py`, `fpke.py`, `kombi.py`, `bcm.py`, `mrr.py`, `elv.py`). **Ноль импортов Qt.** |
| **Desktop GUI** | `src/contitool/gui/` | Интерфейс на `PySide6`, который **не дублирует протокольную логику**, а вызывает те же функции из `core/` и `can/` в фоновом потоке. |
| **CLI** | `src/contitool/cli/main.py` | Консольный интерфейс на `argparse`, разделяющий с GUI единые функции `core/` и `can/` через `CliProgressDisplay.create_reporter()`. Запуск без подкоманды (или `gui` / `wizard`) открывает графическое окно `run_gui()`. |

### Ключевые подсистемы GUI (`src/contitool/gui/`)

- **`MainWindow` (`gui/main_window.py`)**: владеет единым `OperationRunner`, `Workspace`, `CanConnection`, панелью лога/прогресса `ExecutionPanel`, терминалом `TerminalScreen` и стеком из 8 экранов (`StartScreen`, `BusScreen`, `EcuScreen` `19 J533`, `FpkeScreen`, `KombiScreen`, `BcmScreen`, `MrrScreen`, `ElvScreen`).
  - Отслеживает `_active_screen` и `_last_cluster_screen`, чтобы открытый дамп приборной панели `17 FPK_E / Kombi` мог автоматически передавать криптоматериал (например, `IDac`, `GFA`, `K_ffb`, VIN) на экраны `09 BCM`, `13 ACC MRR` и `2B ELV` (`_provide_fpke_cluster_material`).
  - Перехватывает `Stage1SilentError` и предлагает лечение отпечатка `F15B` (`offer_fingerprint_cure()`).
  - При закрытии окна (`closeEvent`) во время активной записи флеш-памяти выставляет `_quit_when_idle` и не обрывает рабочий `QThread` посреди прошивки.
- **`Workspace` (`gui/workspace.py`)**: хранит состояние открытого шлюза `19 J533` (`KINDS = ("cflash", "dflash", "uflash")`, `OPTIONAL_KINDS = ("eeprom", "opbt")`). **Исходные дампы никогда не перезаписываются** — все правки складываются в `<папка>/ContiTool_edited/` (`EDIT_DIR`), а статус «записано в ЭБУ» отслеживается по `SHA-256` файла. `other_ecu_dflash_label()` блокирует ошибочную загрузку `Dflash` от `17 FPK_E`, `2B ELV` или `13 ACC MRR` в рабочее пространство `J533`.
- **`OperationWorker` / `OperationRunner` (`gui/worker.py`)**: гарантирует выполнение строго одной CAN/файловой операции одновременно (single-flight). Передаёт `StepSnapshot`, `ProgressSnapshot` и `LogEntry` из фонового `QThread` в UI через `Qt.ConnectionType.QueuedConnection`, раздельно обрабатывает отмену `OperationCancelledError` и любые ошибки (включая `SystemExit`), формируя объект `Failure` для Problem Report.
- **`CanConnection` (`gui/connection.py`)**: сохраняет выбранный адаптер и порт в `QSettings`, но намеренно **не запоминает** галочку подтверждения терминатора `120 Ом` между запусками (кроме адаптеров со встроенным терминатором `BUILTIN_TERMINATION = ("dpdu", "j2534")` и `canhacker` при включённом аппаратном терминаторе). При смене адаптера корректно закрывает активную сессию `FPK_E` (`close_active_fpke_link()`) и кэш D-PDU (`dpdu.close_session()`).
- **`CanSession` (`gui/can_session.py`)**: выделенный `QThread` для экрана CAN-терминала; оборачивает шину в `_Tap`-прокси и записывает до `50 000` сырых/ISO-TP кадров в `deque[TraceRow]` с расшифровкой UDS/NRC (`describe_uds()`).

### Сквозная инфраструктура (`progress.py`, `storage.py`, `report.py`, `i18n.py`, `updates.py`)

1. **Прогресс и безопасная отмена (`src/contitool/progress.py`)**:
   - `OperationCancelledError` унаследован от **`BaseException`**, а **не** от `Exception`. *Почему это важно:* низкоуровневые CAN-протоколы перехватывают `LINK_ERRORS = (TimeoutError, RuntimeError, can.CanError)` для повторов и откатов. Будь отмена обычным `Exception`, нажатие «Отмена» воспринималось бы как обрыв связи и запускало бы вторую попытку входа в загрузчик; при этом блоки `finally:` для восстановления состояния ЭБУ всё равно выполняются гарантированно.
   - Контекстный менеджер **`reporter.uninterruptible()`** (и декоратор `@_uninterruptible` в `can/workflows.py`) увеличивает счётчик `_writing` на время стирания/записи флеш-памяти: запрос отмены откладывается до завершения критической записи, чтобы не оставить блок полустёртым.
2. **Хранение сессий и бэкапов (`src/contitool/storage.py`)**:
   - `runs_root()` создаёт каталог `contitool_runs/` рядом с приложением (с проверочной записью), а при режиме «только чтение» (например, `Program Files` или карантин `.app` в macOS) автоматически переключается на `Documents/ContiTool/contitool_runs`.
   - Иерархия на каждый ЭБУ:
     - `contitool_runs/<PN>_<FAZIT>/dumps/base_read/` — первое полное чтение (атомарно переименовывается через `keep_as_base()` с переписыванием путей в `manifest.json` через `os.replace`);
     - `contitool_runs/<PN>_<FAZIT>/dumps/<YYYY-MM-DD_HH-MM-SS>_read/` — последующие чтения;
     - `contitool_runs/<PN>_<FAZIT>/dumps/<YYYY-MM-DD_HH-MM-SS>_flashed/` — снимок после записи (`record_flashed()`) с `SHA-256` и картой изменённых диапазонов `changed_ranges()` относительно `base_read`;
     - `contitool_runs/<PN>_<FAZIT>/writes/<YYYY-MM-DD_HH-MM-SS>_<kind>/` — логи и предзаписные бэкапы `*_before.bin`.
3. **Приватность отчётов об ошибках (`src/contitool/report.py`)**:
   - `build_report_zip()` собирает `README.txt`, `issue.md`, `contitool_log.txt`, `traceback.txt`, фрагмент `can.jsonl` (первые `300` + последние `5 000` строк; для файлов `> 16 МБ` читается хвост `4 МБ`) и журналы D-PDU (бюджет `40 МБ`, хвост `8 МБ` на файл).
   - **Никогда** не включает `*.zip`, `*.pem`, `contitool_keys/` и JSON с `"d_hex"`. По умолчанию (`dumps=None`) также полностью исключаются `*.bin`, `*.can.log` и файлы с криптоключами из `_SECRET_SESSION_FILENAMES` (`immo_passport.json`, `mrr_keys.json`, `bcm_keys.json`, `bcm_ffb_backup.json`, `bcm_report.json`, `bcm_report.txt`, `elv_backup_report.json`).
   - `mask_ids()` маскирует домашний каталог ОС (`~`), 26 ключей JSON (`cs`, `kc`, `k_ffb`, `ika_hex`, `active_ika_hex`, `gfa_hex`, `new_gfa_hex`, `S0/S1`, `k5_hex`, `idcode`, `pdu_80_01_hex`, `pdu_80_02_hex` и др.), помеченные секреты в обычном тексте (`IKA`, `GFA`, `K_ffb`, `K_5`, `IDCODE` и др.), последние 6 символов `VIN` и последние 8 цифр `FAZIT`.
4. **Локализация и обновления (`i18n.py`, `updates.py`)**:
   - `tr(ru, en)` с живой перерисовкой GUI через `weakref.WeakMethod` (`subscribe_lang_change()`).
   - Проверка обновлений обращается только к публичному GitHub Releases API (раз в 20 часов) с раздельными каналами `stable` (`releases/latest`) и `candidate` (`-rcN` с автоматическим переходом на финальный релиз).

---

## 2. Адаптеры и CAN-транспорты (`src/contitool/can/`)

В `ports.py` зарегистрировано 9 интерфейсов (`SUPPORTED_CAN_INTERFACES`): `slcan`, `canhacker`, `gs_usb`, `socketcan`, `pcan`, `kvaser`, `vector`, `j2534`, `dpdu`.

| Интерфейс | Модуль | Платформы | 11/29-бит raw CAN | Скорость потока (`0x6F1`/`0x77E`) | Поддержка RAM-моста `J533` |
| :--- | :--- | :--- | :---: | :---: | :---: |
| **`slcan`** (CANable / Lawicel) | `transport.py` | Win / macOS / Linux | Полная | Высокая (с bulk-патчем на Win) | Да |
| **`canhacker`** (CAN Hacker 3.x) | `canhacker.py` | Win / macOS / Linux | Полная + терм. `120 Ом` | Высокая (`send_batch`) | Да |
| **`gs_usb`** (candleLight) | `transport.py` | Win / macOS / Linux | Полная | Максимальная | Да |
| **`socketcan`** (`can0`) | `transport.py` | Linux | Полная | Максимальная | Да |
| **`pcan` / `kvaser` / `vector`** | `transport.py` | Win / Linux | Полная | Максимальная | Да |
| **`j2534`** (PassThru 04.04) | `j2534.py` | Windows | Raw CAN + HW `ISO15765` | Средняя (автоуменьшение пачки) | Нет |
| **`dpdu`** (`VAS 6154 / VNCI`) | `dpdu.py` | Windows x64 | RawMode / `nonraw` / HW UDS | Ограничена VCI (см. ниже) | Только если `every_id_raw=True` |

### `SLCAN`, `SocketCAN` и общий транспорт (`src/contitool/can/transport.py`)

- **Патч потокового чтения SLCAN на Windows (`_tune_slcan_bus`)**:
  - *Почему понадобился:* штатный `python-can` для SLCAN вызывает `serialPortOrig.read(1)` по одному байту — это ~22 системных вызова Win32 (`ReadFile` + `ClearCommError` + `GetOverlappedResult`) на один CAN-кадр (~70 000 IRP/с), из-за чего пропускная способность падала до ~1 530 кадров/с и переполнялся 4-КБ буфер драйвера `usbser.sys`.
  - *Как решено:* `_tune_slcan_bus` подменяет `_recv_internal` на пакетное чтение (`_bulk_read` + `_pop_slcan_line`), увеличивает буфер `usbser.sys` до `SLCAN_RX_BUFFER = 256 КБ` (`tx=64 КБ`), включает `winmm.timeBeginPeriod(1)` (убирая квантование `time.sleep` до 15.6 мс) и выставляет `STmin = 1 мс` в `FlowControl` при длинных ISO-TP ответах.
- **ISO-TP и устойчивость к сбоям (`J533CanLink`)**:
  - `positive_prefix()` сверяет эхо-байты ответа (`0x22`: 2 Б, `0x2E`: 2 Б, `0x31`: 3 Б, `0x36`: 1 Б), отбрасывая запоздавшие дубликаты, и продлевает таймаут на `P2_STAR_WAIT = 6.0 с` при `7F xx 78`.
  - При падении аппаратного канала `uds_session` во время прошивки `0x36` (`HW_TRANSFER_DATA_RETRIES = 2`), `drop_hw_uds()` автоматически переключается на программный ISO-TP (если шина не в состоянии `spent` и не `uds_only`), чтобы не бросить блок со стёртым приложением.

### `CAN Hacker 3.x` (`src/contitool/can/canhacker.py`)

- Адаптер использует тот же USB VID:PID `0483:5740`, что и STM32 CANable, поэтому безымянные устройства `0483:5740` предлагаются в списке дважды (`slcan` и `canhacker`).
- Работает по **бинарному протоколу CarBUS Analyzer v22** поверх `pyserial` (`115 200` бод), а не по ASCII Lawicel/SLCAN:
  - Синхронизация: `A5 00 A5 00 → 5A 00 5A 00`.
  - **Расширенный 6-байтный заголовок** (`cmd, seq, flags[2LE], dsize[2LE]`) используется **строго только для `CMD_MESSAGE (0x40)`** (`20..84` Б полезной нагрузки).
  - **Короткий 4-байтный заголовок** (`cmd, seq, flags, dsize`) — для всех служебных команд и **`CMD_BUS_ERROR (0x48)`** (`48 seq ch_flag 04 <error32>`). *Почему это критично:* на шине без ACK адаптер непрерывно шлёт `0x48`; парсинг `0x48` как 6-байтного заголовка мгновенно рассинхронизировал весь бинарный поток.
  - **`CMD_NOP (0x00)`** принимается строго как `00 00 00 00`; неизвестные байты сдвигают парсер на 1 байт (`resyncs`).
  - Встроенный терминатор `120 Ом` управляется командой `CMD_CHANNEL_CONFIG (0x11)` с флагом `FLAG_CONFIG_TERMINATOR (0x05)` и **повторяется до 3 раз** при потере ACK (`set_terminator()`). На автомобильной шине должен оставаться выключенным.

### `J2534 PassThru 04.04` (`src/contitool/can/j2534.py`, Windows)

- Ищет DLL в 64- и 32-битных ветках реестра `HKLM\SOFTWARE\PassThruSupport.04.04` и заранее проверяет разрядность PE-заголовка (`dll_bits()`).
- По умолчанию открывает сырой канал `PROTOCOL_CAN (5)` с двумя фильтрами `PASS_FILTER` (11-бит и 29-бит), т.к. RAM-Loader `0x6F0/0x6F1` не является ISO-TP.
- При `ERR_BUFFER_OVERFLOW (0x12)` бросает `J2534BufferOverflowError`: вызывающий код очищает RX-буфер (`IOCTL_CLEAR_RX_BUFFER`) и ступенчато снижает размер пачки чтения (`16 КБ → 4 КБ`).
- Для длинной UDS-прошивки `J533` временно переключается в аппаратный `PROTOCOL_ISO15765 (6)` (`uds_session`) с фильтром `FLOW_CONTROL_FILTER` и возвращается в raw CAN при выходе.

### `VW D-PDU` (`VAS 6154 / VNCI 6154A`, `src/contitool/can/dpdu.py`, Windows x64)

- Поставляется с проверенным драйвером `27.2` (`dpdu/VW_PDUAPI_27.2`). Драйверы `30.x/31.x` помечены как нестабильные (`UNSTABLE_DRIVER_MAJOR = 30` — зависание около блока ~550/2975 при прошивке UDS) и требуют явного подтверждения.
- Перед подключением `check_vci_free()` проверяет отсутствие запущенных `ODIS` / `VCTool`, способных захватить или перепрошить VCI, а `PDUModuleConnect` корректно переживает ~30-секундное автообновление прошивки головки (`ERR_FCT_FAILED` + повтор).
- **Двухканальная схема RawMode (`RAWCAN_OBD6_14 = 0x30030003`)**:
  - Отдельная TX-ссылка (`CllCreateFlag = 80 00 00 00`) и RX-монитор (`80 00 00 01`, `CP_CollectTimeout = 10 мс`, фоновый поток `dpdu-rx`, буфер `50 000` кадров).
  - **Порядок кадров и конвейеризация:** по умолчанию `MAX_TX_IN_FLIGHT = 1`, т.к. внутренняя очередь VCI переполняется уже на ~14–50 CoP и начинает перемешивать кадры. Если у конкретного VNCI измеренный RTT стабильно `>= 50 мс` (130–200 мс на кадр нарушали ~150 мс таймаут `03 00 02 00 01` загрузчика `J533`), автоматически включается конвейер до `SLOW_TX_IN_FLIGHT = 4` с мгновенным откатом к `1` при `ERR_TX_QUEUE_FULL (0x70)`.
  - **Пересоздание TX-ссылки (`maybe_recycle_tx`):** у части VNCI внутренний TCP-сервис перезагружается после ~125 000 RawMode TX-примитивов на одной ссылке; поэтому TX-ссылка пересоздаётся на безопасных границах после `20 000` кадров (или `5 000` при освобождении сессии), не трогая RX-монитор.
  - **Трёхуровневый fallback (`fallback_from_silent_raw`)**:
    1. *CAN1 Priming (`_raw_needs_prime`):* некоторые VNCI держат CAN1 в RawMode «глухим», пока не открыт хотя бы один `ISO_15765`-канал. После «прайминга» монитор фильтрует приём строго по ID праймирующей пары — поэтому `_prime_for()` перепраймирует канал под нужную пару из `PRIME_PAIRS` (`0x710/0x77A`, `0x6F0/0x6F1`, UDS-пары всех ведомых ЭБУ и `0x01B/0x01A` для ELV), а `every_id_raw` становится `False` (RAM-мост отключается).
    2. *Фиксированные пары `ISO_11898_RAW` (`nonraw`):* отдельные ссылки под `0x710/0x77A` и `0x6F0/0x6F1`.
    3. *Аппаратный `ISO_15765_3` (`uds_only` / `uds_session`):* 60 точных параметров `ODIS_UDS_COMPARAMS` (идентичных ODIS-E).
- **Почему потоковые операции на D-PDU работают иначе, чем на USB-CAN:**
  - *Латентность TX (3–7 мс против 0.25 мс):* D-PDU не успевает выдерживать темп 1020-кадрового потока входа в Level 8 `FPK_E` (`0.35 мс/кадр`) — через шлюз `J533` эта пачка загружается целиком в ОЗУ шлюза и выстреливается аппаратно командой `BURST-GO`.
  - *Отставание RX-монитора:* на `J533` пачка чтения `0x6F1` ограничена `16 КБ` вместо `64 КБ`; на `13 ACC MRR` быстрое чтение `0x77E` автоматически отключено на D-PDU (используется `XCP SHORT_UPLOAD` + верификация через `XCP BUILD_CHECKSUM`).
  - *Состояние `spent`:* при фатальном обрыве связи с VCI выставляется `bus.spent = True`, чтобы все циклы опроса и `finally:`-обработчики завершались мгновенно без бесполезных таймаутов.

---

## 3. Прозрачный CAN-мост `19 J533` в ОЗУ (`can/bridge.py`, `can/hw_applets.py`)

### Зачем нужен RAM-мост

Штатное приложение шлюза `19 J533` маршрутизирует с диагностической шины (`ch3`) на подшины автомобиля только стандартный 11-битный UDS ISO-TP. Оно **отбрасывает** все сырые и служебные кадры, без которых невозможна работа с памятью и иммобилайзером ведомых блоков:
- пробуждение и зажигание (`KL15 0x3C0`, `NM 0x1B000010`),
- протокол `WFS5 0x01B / 0x01A` (извлечение `IDp` блокиратора `2B ELV`),
- скоростные 11-битные потоки (`0x77E` в `13 ACC MRR`, `0x6F1` в `17 FPK_E`),
- немаршрутизируемые 29-битные шины (`FPK_E 0x1BFCA2xx / 0x17FA0E14`, `BCM XCP / WFS Ch 3`, `MRR XCP 0x1BFEBA00/01`, `ELV 0x1BFD8A0B/0A`).

### Карта каналов `RSCAN0` (`0xFFD00000`) в `3Q0 907 530`

Подтверждена по прошивке `Cflash` (`Port_Config @ 0x0C5B4`, `CanTrcv @ 0x0446BC`). Мост всегда связывает **Diag CAN (`ch3`, `STB = P8_10`)** с выбранным целевым каналом `J533_BUS_CHANNELS`:

| Канал `RSCAN0` | Подшина автомобиля | Основные ЭБУ | Пин `STB` (активный LOW) |
| :---: | :--- | :--- | :---: |
| **`ch0`** | `Komfort CAN` | `17 FPK_E / Kombi`, `09 BCM`, `2B ELV` | `P11_12` |
| **`ch1`** | `Antrieb CAN` (Drivetrain) | `01` Двигатель, `02` КПП | `P11_13` |
| **`ch2`** | `Extended CAN` | `13 ACC MRR`, `A5`, `3C` | `P0_6` |
| **`ch3`** | `Diagnosis CAN` *(хост)* | Разъём OBD / тестер (`T20 Pin 19/9`) | `P8_10` |
| **`ch4`** | `Infotainment CAN` | `5F MIB`, `47` Усилитель | `P0_8` |
| **`ch5`** | `Fahrwerk CAN` (Chassis) | `03 ESP`, `44` Рулевая рейка | `P8_2` |

### Пошаговая работа моста (`J533CanBridge` + `build_j533_can_bridge_applet`)

1. **Вход без изменения флеша:** выполняется вход в заводской RAM-Loader `J533` (`enter_ram_loader()` → `0x0100120E`), после чего в ОЗУ (`0xFEDF8138`) загружается сгенерированный на лету RH850-апплет (~1.5 КБ из `_Rh850Builder`). **Флеш-память `J533` не затрагивается.**
2. **Включение трансиверов и `WAIT_TRCV_SETTLE`:**
   - Апплет настраивает альтернативные функции портов CAN0..CAN5 (`Port 0/1/8/11/18`), переводит в активный `LOW` пин `STB` только для `ch3` и `target_channel` и выставляет **`P18_3 = HIGH` (`DIO 42`)**, подавая питание `+5 В` на шинные трансиверы (которое сбрасывается после `SWRESA` при старте FBL).
   - Выполняет цикл **`WAIT_TRCV_SETTLE`** (`10 000` итераций с подпиткой `SUB_WDT`, ~4–5 мс при 80 МГц), чтобы питание и трансиверы стабилизировались до перевода `RSCAN0` в режим коммуникации.
3. **Настройка `RSCAN0` и аппаратная фильтрация `GAFL`:**
   - Копирует живой тайминг 500 кбит/с из `C3CFG (0xFFD00030)` в `CtargetCFG`.
   - По умолчанию ставит wildcard-правила (`GAFLID=0, GAFLM=0`) в 32-элементные FIFO (`RFCC0`: `ch3 → target`, `RFCC1`: `target → ch3`). При передаче `target_rx_filter` (от 1 до 15 точных `(can_id, is_extended)` правил — используется в `FPK_E`, `BCM`, `MRR`, `ELV`) отсекает фоновый трафик автомобиля **аппаратно в кремнии `RSCAN0`** до попадания в FIFO.
   - Использует строго по одному TX-буферу на направление (`TM48` на `ch3` и `TM[16*target]` на целевом канале) для сохранения строгого порядка FIFO.
   - По выходу в рабочий режим шлёт маяк готовности **`0x6F1: J533BRDG`**.
4. **Рабочий цикл, `BURST-GO` и защита от зависания:**
   - На каждой итерации обновляет сторожевые таймеры `WDTA0` (`0xFFED0000`) и `WDTA1` (`0xFFED1000`).
   - Проверяет команду выхода **`0x6F0: STOPBRDG`** *до* ожидания отправки в подшину и сбрасывает застрявшую TX-передачу через `TMTAR` за ~5–10 мс — поэтому отключённая подшина без ACK не блокирует выход.
   - Опциональный режим **`0x6F0: BURST-GO`** позволяет самому шлюзу выстрелить заранее загруженную таблицу 29-битных кадров в подшину на полной скорости шины (интервал `~60 мкс`), отвечая `0x6F1: BURST-OK` или `BURST-NA` (при потере ACK).
   - Имеет автоматический таймаут простоя `idle_limit` (`40 000 000` итераций по умолчанию; `160 000 000` на время стирания 256-КиБ секторов `13 ACC MRR`).
5. **Чистый возврат в приложение:** по `0x6F0: STOPBRDG` (или по таймауту) апплет отвечает `0x6F1: BRDG-END` и вызывает аппаратный сброс `SWRESA (0xFFF80A04)`. Хост ждёт перезагрузку (`1.4 с`) и подтверждает возврат в штатное приложение `J533` через `_probe_app_or_fbl()` (наличие прикладных DID `0xF197`/`0x0600`).

---

## 4. Сканер CAN-шины и реестр ЭБУ (`src/contitool/can/ecus.py`)

`ECU_SPECS` описывает все 6 поддерживаемых ЭБУ MQB:

| Код (`kind`) | Адрес VW | UDS TX → RX | Паддинг FC | Подшина `J533` | Нужен ли мост для памяти | Прямое пробуждение |
| :--- | :---: | :---: | :---: | :--- | :---: | :---: |
| `j533` | `19` | `0x710 → 0x77A` | `0x00` | Сам шлюз | Нет (RAM-Loader) | Нет |
| `fpke` | `17` | `0x714 → 0x77E` | `0x00` | `ch0` Komfort | **Да** | **Да** (`0x3C0/0x663/0x585/0x3BE`) |
| `kombi` | `17` | `0x714 → 0x77E` | `0x00` | `ch0` Komfort | **Нет** (чистый UDS) | **Да** |
| `bcm` | `09` | `0x70E → 0x778` | `0xAA` | `ch0` Komfort | **Да** | **Да** (`0x1B000010` + `0x3C0`) |
| `mrr` | `13` | `0x757 → 0x7C1` | `0x00` | `ch2` Extended | **Да** | Нет |
| `elv` | `2B` | `0x731 → 0x79B` *(+ 29-бит `0x17FC0231/0x17FE0231`)* | `0x55` | `ch0` Komfort | **Да** | **Да** (`0x1B000010` NM) |

**Как работает `can_scan_bus()`:**
1. Сначала всегда опрашивает `19 J533` (`0x710/0x77A`), определяет состояние приложения/FBL (`22 F1DF` бит 2) и возможность RAM-моста (`gw_bridge_capable`).
2. **Топология через шлюз (`topology="gateway"`):** опрашивает уникальные UDS-адреса ведомых блоков (`0x714` классифицируется на `fpke` vs `kombi` через `is_kombi_ident()` / `is_fpke_ident()`). Если первый сырой запрос остался без ответа, повторяет через `150 мс` (первый кадр будит спящий ведомый блок).
3. **Прямая топология (`topology="direct"`):** если шлюз не ответил, запускает специфические последовательности пробуждения для `17 FPK_E/Kombi`, `09 BCM` и `2B ELV` (с переходом на 29-битный UDS ELV при необходимости).
4. **Вычисление `capabilities`:** определяет доступность `"uds"`, `"memory"`, `"bridge_memory"`, `"dtc"`, `"terminal"` и выставляет неблокирующие предупреждения (например, о 29-битном D-PDU или отсутствии моста).

---

## 5. Обновления подсистемы `19 J533` в ветке `2.3.x`

Базовые протоколы шлюза `J533` подробно описаны в [`can-read-write.md`](can-read-write.md), [`component-protection.md`](component-protection.md) и [`engineering-and-swap.md`](engineering-and-swap.md). В версии `2.3.x` к ним добавлены:
- **Апплеты аппаратной идентификации и SPI EEPROM (`can/hw_applets.py`, `core/hw_extra.py`):**
  - `OPBT_READER_STUB` — чтение 256 Б Extra Area (`0xFF300000` через переключение `BFASELR = 0xFFC59008`): `OPBT0..OPBT8`, 16-байтный `IDCODE`, биты OTP/Security и 32-байтный SCDS `Chip ID (0xFFCD00E0)`.
  - `EEPROM_M95640_READER_STUB` — чтение внешней 8-КБ SPI EEPROM `ST M95640` через `CSIH1` (`P10.11 CS#`) с разбором 96-элементной NvM-таблицы, `RDSR`, Long Coding, Verbauliste, DTC и `NvM 0x5E` (маска CP и флаги инженерного режима).
  - `build_m95640_writer_payload` — запись изменённых 32-байтных страниц той же EEPROM (`WREN`, `WRITE`, опрос `RDSR.WIP`); `can write-eeprom` проверяет владельца, сохраняет прежний образ и читает всё обратно.
- **Движок параметрии `ZDC` и ODIS XML (`core/zdc.py`, `core/zdc_templates.py`):**
  - Динамический разбор таблицы UDS `0x34` из родного `Cflash.bin` (`parse_cflash_zdc_upload_map()`), полный round-trip ODIS XML (`parse_odis_zdc_file` / `build_odis_zdc_file`), редактирование `ZDC #1` (MKE), `#2` (SSA), `#4` (FPA, включая поворотную шайбу `4MOTION Active Control`, гибридные слоты `Inst1`, ограничение `FPA_SHARED_SECTIONS = 206`) и `#6` (BEM, 9 слотов + 21 ROM-профиль).
- **Multi-FSC и защита от чужого `VCRN` (`core/patcher.py`, `core/analyzer.py`):**
  - Разделение слотов на `active_fscs` (родной `VCRN`) и `foreign_fscs` (чужой донорский `VCRN`); родные сертификаты сохраняются побайтово, чужие не подставляют донорский VIN и заменяются чистыми 192-байтными заводскими Multi-FSC слотами.
- **Модульные двуязычные таблицы DTC (`core/dtc.py`, `dtc_{j533,fpke,bcm,mrr,elv}.py`):** единая классификация `active` / `stored` / `untested` и ODIS-описания для всех пяти диагностируемых семейств ЭБУ.
