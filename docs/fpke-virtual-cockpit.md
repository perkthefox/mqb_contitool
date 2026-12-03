# Цифровая приборная панель `17 FPK_E / Virtual Cockpit` (Continental `RH850/D1L`)

[![Read in English](https://img.shields.io/badge/lang-English-blue)](fpke-virtual-cockpit.en.md) • [К оглавлению `docs/`](README.md)

В этом документе описана техническая архитектура работы **ContiTool** с цифровой приборной панелью **VAG MQB `17 FPK_E / Virtual Cockpit / Active Info Display`** (производства **Continental**, микроконтроллер **Renesas `RH850/D1L`**): карта флеш-памяти, 12 подтверждённых профилей ПО, шина CAN и фоновое поддержание зажигания, постоянная диагностическая сессия, быстрое потоковое чтение `RSCAN0`, аппаратная проверка чистоты `FACI Blank Check`, дифференциальная запись `DataFlash`, работа с ключами на катушке, перенос данных `A → B` и организация кода.

---

## 1. Аппаратная платформа, карта памяти и профили ПО

### Микроконтроллер `RH850/D1L` и карта памяти (`src/contitool/core/fpke.py`)

| Область памяти | Базовый адрес | Размер | Назначение |
| :--- | :---: | :---: | :--- |
| **`CFLASH`** (CodeFlash) | `0x00000000` | `2 МиБ` (`0x200000`) | Основная прошивка и загрузчик (`BOLO`, таблица открытых ключей RSA, контрольная сумма `fpke_crc32_app`, сжатие `Okumura LZSS`) |
| **`BFLASH`** (BootFlash) | буферный доступ | `96 КиБ` | Первичный загрузчик и сервисные структуры (читается через `build_fpke_bflash_buf_applet`) |
| **`UFLASH`** (UserBoot) | `0x01000000` | `32 КиБ` (`0x8000`) | Пользовательский загрузчик (читается через `build_fpke_uflash_buf_applet`) |
| **`DFLASH`** (DataFlash) | `0xFF200000` | `64 КиБ` (`0x10000`) | Пул `Renesas EEL T01` (`0x0000..0xDFFF`, блоки по `64 Б` с 24-битной КС `eel_cs24`) + сектор `.FBL_RSAKEY @ 0xED00` |
| **`Extra Area`** (OPBT / OTP) | `0xFF300000` | `256 Б` | Опциональные байты конфигурации контроллера (`validate_fpke_extra_area`, `analyze_fpke_extra_area`) |

Проверка совместимости (`fpke_is_non_continental`, `is_fpke_ident`, `fpke_support_info`) отсекает панели Bosch, Visteon / JCI, MQB-Evo и аналоговые `VDD`.

### 12 подтверждённых профилей ПО (`FPKE_PROFILES`, `src/contitool/can/fpke.py`)

| Профиль | Платформа / каталожные номера | Канал `CanTp` | Примечание |
| :--- | :--- | :---: | :--- |
| **`83a`** | Audi FPK_E (`83A 920 700 E`, SW `6170`/`6181`) | `9` | Базовый профиль Audi Virtual Cockpit |
| **`5400`** | Audi FPK_E (`83A 920 700 D`, SW `5400`) | `9` | Семейство Audi `83A...D` |
| **`5320`** | Audi FPK_E (`83A 920 700 D`, SW `5320`) | `9` | Семейство Audi `83A...D` |
| **`4320`** | Audi FPK_E (`83A 920 700 B / 800 B`, SW `4320`) | `9` | Семейство Audi `83A...B` |
| **`4193`** | SEAT / VW FPK_E (`6F0 920 790 A`, SW `4193`) | `9` | Платформа A0 / MQB |
| **`1703`** | VW / Škoda FPK_E (`5E0 920 790 A`, SW `1703`) | `3` | Базовый профиль VW/Škoda |
| **`1701`** | SEAT / VW FPK_E (`5F0 920 790 A / 2G0 920 790 A`) | `3` | Совместим по RAM-карте с `1703` |
| **`1711`** | VW / Škoda FPK_E (`5E0 920 790 A`, SW `1711`) | `3` | Совместим по RAM-карте с `1703` |
| **`1691`** | VW / Škoda FPK_E (`565 920 790 A`, SW `1691`) | `3` | Совместим по RAM-карте с `1703` |
| **`1651`** | VW FPK_E (`17A 920 790 A`, SW `1651`) | `3` | Отдельная RAM-карта (`0xFEDEB078`) |
| **`0640`** | SEAT / VW FPK_E (`5F0 920 790`, SW `0640`/`0620`) | `3` | Раннее поколение SW `06xx` |
| **`0510`** | VW FPK_E (`17A 920 790`, SW `0510`) | `3` | Раннее поколение SW `05xx` |

Профиль определяется автоматически функцией `fpke_detect_sw_profile()` по `DID F189` (версия ПО) и `F187 / F191` (каталожный номер).

---

## 2. Каналы CAN, поддержание питания на столе и постоянная сессия

### Идентификаторы CAN (`FpkeCanLink`)

| Назначение | CAN ID | Примечание |
| :--- | :---: | :--- |
| **Штатный UDS ISO-TP** | `0x714 → 0x77E` | 11-бит, `500 кбит/с` |
| **Потоковый вывод `RSCAN0`** | `0x6F1` (RX) | Быстрая передача чанков по `1024 Б` (~`26 КБ/с`) |
| **Сервисные 29-битные каналы** | `0x1BFCA2EC / ED / EE`, `0x17FA0E14` | Расширенные диагностические и межблочные каналы |
| **Пробуждение и зажигание на столе** | `0x1B000010` (NM), `0x3C0` (`Klemmen_Status_01`) | `0x3C0` отправляется с корректной КС `CRC8H2F` (`fpke_e2e_crc`); `set_kl15(True/False)` разделяет общий счётчик `_kl15_cnt` и блокировку `_kl15_lock` с фоновым потоком |
| **Имитация шины автомобиля** | `0x663`, `0x585`, `0x3BE`, `0x5BF` (MFL), `0x31B / 0x0FD / 0x65D / 0x040` | Вспомогательные кадры (`build_fpke_drive_frame`) для стендового тестирования экрана и индикации |

### Постоянная сессия и сервисный уровень

- **`open_or_reuse_fpke_link()` / `get_active_fpke_link()`:** ContiTool удерживает единую живую сессию `FpkeCanLink` между последовательными операциями (чтение, проверка, запись, работа с катушкой), чтобы не переустанавливать сервисный уровень каждый раз и не терять `TesterPresent` / `Kl.15`.
- **`fpke_ensure_level8()` / `fpke_authenticate_fd11()`:** проверяет текущий уровень доступа (`fpke_check_level8`), при необходимости инициализирует профильную сервисную сессию (`fpke_establish_level8`, проверяя `fpke_verify_level8_control`) и выполняет авторизацию `FD11` (`build_fd11_proof`) для доступа к сервисам `UDS 0x23` (`fpke_read_memory_0x23`) и `UDS 0x3D` (`fpke_write_memory_0x3d`).
- Все встроенные сервисные апплеты проходят автоматическую самопроверку целостности (`verify_fpke_self_tests`) перед исполнением.

---

## 3. Чтение всех областей памяти (`can_fpke_full_read`, `can_fpke_read_region`)

### Быстрое чтение через `RSCAN0` (`0x6F1`)

- Апплет `build_fpke_can_stream_applet()` (в ОЗУ контроллера `RH850/D1L`) читает память чанками по **`1024 Б`** и отправляет поток кадров на CAN ID `0x6F1` со скоростью около **`26 КБ/с`** (в десятки раз быстрее побайтового `UDS 0x23`).
- Для чтения `BFLASH` (`96 КиБ`) и `UFLASH` (`32 КиБ`) применяются специализированные буферные апплеты (`build_fpke_bflash_buf_applet`, `build_fpke_uflash_buf_applet`).

### Детерминированное чтение `DataFlash` с `FACI Blank Check` (`fpke_read_dflash_blank_checked`)

- **Зачем это нужно:** на `RH850/D1L` стёртые 4-байтные ячейки `DataFlash` при обычном чтении шины возвращают недетерминированный шум (`ECC`/незаписанное состояние). Если такой дамп записать внешним программатором или проанализировать как обычный файл, `EEL T01` может увидеть ложные заголовки.
- **Как решено в ContiTool:** апплет `build_fpke_dflash_bc_applet()` (`src/contitool/can/hw_applets.py`) выполняет аппаратную команду `RV40F FACI Blank Check (0x71)` для каждого 4-байтного слова, формирует битовую маску `BCST` (`eel_faci_word_mask`) и заменяет все чистые слова детерминированными байтами `0xFF` (`normalize_fpke_dflash_for_faci`). Полученный 64-КиБ `DataFlash.bin` полностью совместим с внешними программаторами и офлайн-анализатором.

---

## 4. Запись `DataFlash`, сброс `SWRESA` и перенос данных

### Дифференциальная запись `DataFlash` (`fpke_write_dflash_blocks_in_session`, `can_fpke_write_dflash`)

1. **Выбор изменённых блоков:** сравнивается исходный и целевой 64-КиБ образ `DataFlash` по 64-байтным физическим блокам (`FACI` стирает DataFlash гранулярностью `64 Б`). Записываются только отличающиеся блоки.
2. **Аппаратный апплет `build_fpke_dflash_write_applet()`:** для каждого 64-байтного блока выполняет аппаратное стирание блока и пословную (4 Б) запись через контроллер `RV40F FACI`, пропуская полностью чистые `0xFFFFFFFF` слова, чтобы сохранить корректное состояние `Blank Check` для `EEL T01`.
3. **Защита от медленных адаптеров:** на адаптерах с ограниченной пропускной способностью / задержками `D-PDU` или `J2534` введён лимит `FPKE_SLOW_ADAPTER_MAX_BLOCKS = 128` на одну сессию записи с предупреждением о риске обрыва; при необходимости запись выполняется пакетами.
4. **Аппаратный сброс (`fpke_trigger_swresa_reset`):** после записи вызывается апплет `build_fpke_swresa_reset_applet()`, который записывает последовательность программного сброса в регистр `SWRESA (0xFFF80A04)`, гарантируя полную переинициализацию `EEL T01` и `NvM` с чистого старта.

### Структура данных `EEL T01`, перенос `A → B`, ключи и `BOLO / ODX`

- **Парсер пула `EEL T01` (`fpke_eel_layout`, `eel_parse_pool`, `eel_append_records`):** читает и дописывает логические записи с пересчётом 24-битной контрольной суммы `eel_cs24` и корректным маскированием слов `eel_remask`.
- **Паспорт и перенос `A → B` (`extract_fpke_immo_passport`, `plan_fpke_a_to_b_transfer`, `transfer_fpke_donor_to_target`):**
  - Извлекает VIN, CS, MAC, конфигурацию 8 партнёров `WFS5` (`FPKE_IMMO_PARTNERS`: `MSG_1..4`, `GSG`, `ELV`, `OCU`, `VTS`), таблицу транспондеров (`parse_fpke_transponders`), ключи защиты компонентов, производный радиоключ `K_ffb = AES128_ECB_ENC(K_c, FPKE_FFB_C16)` (`fpke_derive_k_ffb`) и показания пробега по голосованию копий (`vote_fpke_odometer`).
  - Сформированный план переноса (`compare_fpke_immo_passports`, `format_fpke_transfer_plan`) переносит данные исходной панели в целевую, не затрагивая аппаратные калибровки дисплея и конфигурацию целевой панели.
- **Работа с катушкой ключей (`fpke_coil_poll_transponder`, `fpke_extract_live_s0_s1_from_coil`, `fpke_prepare_additive_coil_learning`, `fpke_start_coil_key_learning`, `fpke_learn_next_key_on_coil`, `fpke_finish_coil_key_learning`):**
  - Взаимодействует напрямую с RAM-состояниями катушки (`ram_s0_addr`, `ram_slots_flag_addr`, `ram_recog_state_addr`, `ram_last_key_id_addr`) и записями `EEL 0x67 / 0x68 / 0x69`, поддерживает MAC-команды `2E 02E1` (`build_fpke_02e1_request`) и запись конфигурации `2E 02F7` (`build_fpke_02f7_payload`), обеспечивая добавление новых ключей без потери существующих.
- **Загрузчик `BOLO`, RSA и подпись `ODX`:** `analyze_fpke_cflash_bootloader()`, `analyze_fpke_dflash_fbl_key()`, `apply_fpke_cflash_rsa_patch()`, `apply_fpke_dflash_fbl_rsa_key()` и `sign_fpke_odx_datablock()` обеспечивают синхронную работу с публичным ключом RSA в `CFLASH` и `.FBL_RSAKEY @ 0xED00` и подпись пользовательских `ODX`-контейнеров.

---

## 5. Организация в коде

| Файл | Назначение |
| :--- | :--- |
| `src/contitool/core/fpke.py` | Карта `RH850/D1L`, парсер `EEL T01`, `FACI` нормализация, `AES-128`, `K_ffb`, MAC `02E1`, конфигурация `02F7`, разбор паспорта, `BOLO / RSA / ODX`, голосование пробега, сравнение и перенос `A → B`. |
| `src/contitool/can/fpke.py` | `FpkeCanLink`, постоянная сессия, `FPKE_PROFILES` (12 профилей), `fpke_detect_sw_profile`, общий `0x3C0` `CRC8H2F`, потоковое чтение `0x6F1`, дифференциальная запись `DataFlash`, сброс `SWRESA` и мастер катушки ключей. |
| `src/contitool/can/hw_applets.py` | Аппаратные `RH850` апплеты `RV40F FACI`: `build_fpke_dflash_bc_applet()`, `build_fpke_dflash_write_applet()`, `build_fpke_swresa_reset_applet()`. |
| `src/contitool/core/dtc_fpke.py` | Справочник кодов неисправностей `17 FPK_E` (двуязычный RU/EN). |
| `src/contitool/gui/screens/fpke.py` | Экран `FpkeScreen`: чтение всех областей памяти, офлайн-просмотр дампов, редактор параметров, перенос `A → B`, мастер катушки ключей, `BOLO / ODX` и DTC. |
| `src/contitool/cli/main.py` | Подкоманды CLI для диагностики, чтения, офлайн-анализа, переноса и записи `17 FPK_E`. |
