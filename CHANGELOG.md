# Changelog / История изменений

## Unreleased

- 🇷🇺 **6C камера заднего вида (`5Q0980556`, SW `0231`) — новый блок:** статус калибровки, резервная копия, коды неисправностей с текстом, чтение датасета и полный дамп, углы камеры, редактор датасета (сохраняет новый файл ODIS). Также `contitool rvc`. Запись углов и сохранённого блока проверена только на имитации камеры; запись датасета выключена.
- 🇷🇺 **6C Area View (`5Q0907556`)** распознаётся и показывается с идентификацией, кодировкой и номером датасета, без других функций.
- 🇬🇧 **6C rear view camera (`5Q0980556`, SW `0231`) — new unit:** calibration status, backup, fault codes with text, dataset read and full dump, camera angles, dataset editor (saves a new ODIS file). Also as `contitool rvc`. Writing angles and a saved block is tested on a simulated camera only; writing a dataset is switched off.
- 🇬🇧 **6C Area View (`5Q0907556`)** is recognised and shown with its identification, coding and dataset number, nothing else yet.

## 2.3.0-rc63 — 2026-12-28

> [!IMPORTANT]
> **RC63** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC63** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC62

- **13 ARS4B Radar (`2Q0 907 572`) — устранена спорадическая «Защита компонентов» (`U110100`) в блоке подушек `15 Airbag` (`J234`) после патча `CP OFF`:**
  - В патче `cp_off` закрыта ветка инициации KS2-авторизации в автомате `SM3` (`SM3_WAIT_KS_READY`, `e2 XX -> e8 XX` на проверке `KS_IsReady()`): радар больше не инициирует обмены `40 01 03` на `0x17FE0157` и не отправляет шлюзу `19 J533` отказ `7F 80 02 35` (`NRC 0x35`), из-за которого `J533` помечал слот `2` статусом `AUTH FAILED (3)`, переводил общее состояние `KS_GetOverallSystemState()` в `3` и при периодической переавторизации (~60 с / начало движения) отправлял `15 Airbag` заведомо невалидный MAC (`op = 8`), немедленно вызывавший `U110100` в подушках. При опросе со стороны `J533` радар отвечает штатным `7F 80 01 21` (статус слота `2`, без каскада на другие блоки и без ошибок в `19 J533`), при этом `SM3_IsInitialized()` и `KS_Ready` по-прежнему выставляются в `1`.
  - Исправлен ранний возврат `CP_IsActive()` (`cp_is_active_va - 0x10`: `48 23 -> 48 03`, `se_li r3, 2 -> se_li r3, 0`), из-за которого при заглушенном `CP_Main` функции `CP_IsActive()` / `Ks_GetCpState()` возвращали `2` (`NOT_INITIALIZED`) вместо `0` (`CP_INACTIVE`).
  - Оба исправления динамически находятся на всех версиях ПО `2Q0 907 572` (Gen1 `0155–X371` и Gen2 `P380–0401`), не затрагивают режим только `SWaP` (`cp_off=False`) и автоматически обновляют ранее пропатченные до RC63 дампы при повторном патче и прошивке.

### 🇬🇧 Changes since RC62

- **13 ARS4B Radar (`2Q0 907 572`) — fixed sporadic Component Protection (`U110100`) in `15 Airbag` (`J234`) after `CP OFF` patching:**
  - Disabled unsolicited KS2 authentication initiation in the radar's `SM3` state machine (`SM3_WAIT_KS_READY`, `e2 XX -> e8 XX` on the `KS_IsReady()` check) whenever `cp_off` is active: the radar no longer sends `40 01 03` on `0x17FE0157` or replies with `7F 80 02 35` (`NRC 0x35`) on key mismatch, which previously caused `19 J533` to mark ACC slot 2 `AUTH FAILED (3)`, flip `KS_GetOverallSystemState()` to `3`, and send deliberately invalid `80 02` MACs (`op = 8`) to dependent Verbund slaves such as `15 Airbag` during periodic re-authentication (~60 s / start of driving). If polled by `J533`, the radar now stays in its built-in `7F 80 01 21` NACK handler (recorded by `J533` as slot status `2`, with no gateway DTC and no cascade to other ECUs) while still completing `SM3_IsInitialized() == 1` / `KS_Ready == 1`.
  - Fixed the `CP_IsActive()` early-return branch (`cp_is_active_va - 0x10`: `48 23 -> 48 03`, `se_li r3, 2 -> se_li r3, 0`) so `CP_IsActive()` / `Ks_GetCpState()` returns `0` (`CP_INACTIVE`) instead of `2` (`NOT_INITIALIZED`) when `CP_Main` is stubbed.
  - Both patches resolve dynamically across all Gen1 (`0155–X371`) and Gen2 (`P380–0401`) `2Q0 907 572` firmware builds, leave `SWaP`-only (`cp_off=False`) stock images untouched, and automatically upgrade pre-RC63 `cp_off` images when re-patched and reflashed.

## 2.3.0-rc62 — 2026-12-28

> [!IMPORTANT]
> **RC62** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC62** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC61

- **19 J533 — запись внешней EEPROM `ST M95640` (`#445`, `#446`, `#447`, `#448`, `#449`):**
  - Добавлен RH850 RAM-апплет постраничной записи 32-байтных страниц (`WREN`, проверка `WEL`, `WRITE`, опрос `WIP`, отказ при защите `BP1:BP0` и восстановление `Port 10` / `CSIH1`).
  - Добавлены `can_write_eeprom()`, CLI-команда `can write-eeprom -i Eeprom.bin --yes` и кнопка **«Записать файл EEPROM…»** на странице «EEPROM и OPBT»: обязательный бэкап, сверка `FAZIT`/`VCRN` по соседним `Cflash.bin`/`Dflash.bin`, проверка номера детали, версии ПО и `CRC-16`, запись только изменившихся страниц и полный readback.
- **19 J533 — диагностический фильтр шлюза (`22 539B` / `22 539C`) и его сброс (`#441`, `#442`, `#443`, `#444`, `#454`):**
  - При сканировании шины и перед чтением `17 Kombi` (`SL 7`) проверяется сам диагностический фильтр шлюза (`22 539B`), а контакт капота `09 BCM` (`22 1961`) остаётся запасным вариантом.
  - Добавлена отдельная вкладка **«Диагностический фильтр»** со статусом, историей выключений (`22 539C`) и кнопкой **«Выключить и очистить историю»**, которая за одну сессию RAM-loader сохраняет EEPROM, сбрасывает фильтр в состояние «не активировался» (сохраняя лимиты км), очищает историю и проверяет запись чтением назад.
- **19 J533 — ПО `6383` (e-Golf): `KSCHUTZ` и загрузчик `SA2` (`#437`, `#438`, `#439`):**
  - Исправлена ложная «неизвестная модификация (`NOT_FOUND`)» в «Адаптации IKA/CP» для сборок с callback по адресам `0x0009xxxx`.
  - Число повторов скрипта `SA2` (`11` или `12`) теперь читается из `CodeFlash` самого блока (в том числе при смещении в boot-области), а при отсутствии `CodeFlash` (например, при прошивке FRF) используется автоматический повтор `11 ↔ 12` при ответе `7F 27 35`.
- **19 J533 — прогноз запаса хода электромобиля (`ZDC #3`, `0x3080`) и импорт ODIS (`#440`, `#453`):**
  - Блок параметрии `0x3080` подписан, добавлен редактор датасета `5J00` (пороги предупреждения о малом запасе хода, масса, сглаживание, ограничения мощности, источник данных маршрута).
  - Импорт файлов ODIS XML теперь принимает запись байтов `0x35,0x4A,…` и загружает все блоки из многоблочного файла.
- **17 Kombi (V850E2) — больше приборок и повторное чтение при открытом `SL 7` (`#470`):**
  - Добавлены известные адреса буферов для `3G0920798A` SW `0480` (включена в проверенные), `5GE920870` (e-Golf) SW `2300` и `5E0920751D` (Škoda) SW `8311`.
  - Исправлено повторное чтение после перезапуска ContiTool при ещё открытом `SL 7` на прошивках с неизвестным адресом буфера (запускается поиск в RAM с проверкой CRC-32).
- **D-PDU / `VAS6154A` — multi-URID allowlist priming (`#421`):**
  - Официально влит PR с поддержкой multi-URID allowlist priming для `VAS6154A` (`VW_PDUAPI_27.2`), расширением allowlist в RAM-мосте `J533` и пробой шлюза на холодном старте `FPK_E`.

#### Благодарности

- Огромное спасибо **[@magna413](https://github.com/magna413)** за масштабный вклад — 16 тщательно проработанных и проверенных на реальном железе PR (`#437`–`#449`, `#453`, `#454`, `#470`): запись внешней EEPROM `M95640`, диагностический фильтр и его сброс, поддержку e-Golf SW `6383` (`KSCHUTZ`, `SA2`, редактор `ZDC #3`), исправление импорта ODIS и поддержку новых приборок `17 Kombi`!
- Большое спасибо **[@pokucis](https://github.com/pokucis)** за исследование и реализацию multi-URID allowlist priming для `VAS6154A` (`#421`), благодаря чему RAM-мост `J533` заработал на primed-адаптерах `VAS6154A`!

### 🇬🇧 Changes since RC61

- **19 J533 — external `ST M95640` EEPROM programming (`#445`, `#446`, `#447`, `#448`, `#449`):**
  - Added a firmware-independent RH850 RAM applet for 32-byte EEPROM page writes (`WREN`, `WEL` check, `WRITE`, `WIP` polling, `BP1:BP0` write-protect guard, and full `Port 10` / `CSIH1` register restore).
  - Added `can_write_eeprom()`, CLI `can write-eeprom -i Eeprom.bin --yes`, and the **"Write EEPROM file…"** button on the EEPROM & OPBT page with mandatory backup, `FAZIT`/`VCRN` ownership checks against sibling `Cflash.bin`/`Dflash.bin`, part/SW/`CRC-16` validation, changed-page-only writes, and full readback verification.
- **19 J533 — gateway diagnostic filter (`22 539B` / `22 539C`) and clear (`#441`, `#442`, `#443`, `#444`, `#454`):**
  - Bus scan and `17 Kombi` (`SL 7`) preflight now query the gateway's own diagnostic filter (`22 539B`), keeping the `09 BCM` bonnet contact (`22 1961`) as fallback.
  - Added a dedicated **"Diagnostic filter"** page showing status, deactivation history (`22 539C`), and a **"Turn off and clear history"** action that backs up the EEPROM, resets the filter to never activated (preserving distance limits), clears history, and verifies readback in a single RAM-loader session.
- **19 J533 — SW `6383` (e-Golf): `KSCHUTZ` and FBL `SA2` rounds (`#437`, `#438`, `#439`):**
  - Fixed the false "unknown modification (`NOT_FOUND`)" in IKA/CP adaptation for builds placing the callback at `0x0009xxxx`.
  - Reads the FBL `SA2` loop count (`11` or `12`) from the ECU's own `CodeFlash` (including shifted boot-area offsets), with automatic `11 ↔ 12` retry on `7F 27 35` when no `CodeFlash` backup is available (e.g. FRF flashing).
- **19 J533 — electric range prediction (`ZDC #3`, `0x3080`) and ODIS import (`#440`, `#453`):**
  - Named dataset block `0x3080` and added the `5J00` range prediction editor (low-range warning thresholds, vehicle mass, consumption smoothing, power limits, and route data source).
  - Fixed ODIS XML import to accept `0x35,0x4A,…` byte notation and import all `<PARAMETER_DATA>` blocks from multi-block files.
- **17 Kombi (V850E2) — more clusters and re-reading while `SL 7` is open (`#470`):**
  - Added known staging buffer addresses for `3G0920798A` SW `0480` (added to verified versions), `5GE920870` (e-Golf) SW `2300`, and `5E0920751D` (Škoda) SW `8311`.
  - Fixed re-reading after restarting ContiTool while `SL 7` is still open on clusters with unknown staging addresses by falling back to RAM search with CRC-32 validation.
- **D-PDU / `VAS6154A` — multi-URID allowlist priming (`#421`):**
  - Merged the multi-URID allowlist priming PR for `VAS6154A` (`VW_PDUAPI_27.2`), enabling `J533` RAM-bridge target RX allowlist expansion and cold-start gateway probing for `FPK_E`.

#### Acknowledgments

- Huge thanks to **[@magna413](https://github.com/magna413)** for an extraordinary set of 16 well-tested, hardware-verified pull requests (`#437`–`#449`, `#453`, `#454`, `#470`): external `M95640` EEPROM writing, gateway diagnostic filter UI and EEPROM clear, e-Golf SW `6383` support (`KSCHUTZ`, `SA2`, `ZDC #3` range editor), ODIS multi-block import, and additional `17 Kombi` cluster support!
- Many thanks to **[@pokucis](https://github.com/pokucis)** for researching and implementing multi-URID allowlist priming on `VAS6154A` (`#421`), unlocking `J533` RAM-bridge operations on primed `VAS6154A` adapters!

## 2.3.0-rc61 — 2026-12-27

> [!IMPORTANT]
> **RC61** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC61** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC60

- **17 FPK_E — прямое подключение через `CANable / SLCAN` (`slcan` / `canhacker`) и повторные попытки `Level 8` (`#467`, `#468`):**
  - Расширена сетка межкадровых интервалов прямого потока `Level 8` на последовательных USB-адаптерах `slcan` / `canhacker` до `(1.25, 2.40, 3.50)` мс без догоняющего сжатия интервала после задержек записи Windows `usbser.sys`, чтобы периодические 6–8-кадровые пачки приборки (`~2.2–2.3 мс` на `500 кбит/с` CAN) и `1 мс` кадрирование USB Full-Speed не переполняли и не переставляли очередь в 3 аппаратных TX-mailbox `STM32 bxCAN` (при межфреймовом таймауте приёмника панели `~100 мс`).
  - Для финальных 4 чередующихся кадров потока (`0x1BFCA2ED` / `0x17FA0E14`) на последовательных адаптерах увеличен минимальный зазор до `7.5 мс`, что исключает обгон `0x1BFCA2ED` более приоритетным по CAN ID кадром `0x17FA0E14` внутри `bxCAN` и выдерживает `STmin = 5 мс` из ответа `FlowControl` (`0x17F8140E = 30 0F 05`, `#468`).
  - В `_tune_slcan_bus` добавлены неблокирующий опрос RX (`_slcan_poll_rx`) во время паузы после потока (предотвращает переполнение малых буферов VCP `stmcdc.sys`, `#467`) и учёт одиночных отказов отправки `\x07` (`BEL`).
  - Исправлен преждевременный сброс `prof_name = initial_prof_name` до завершения `fpke_verify_level8_control`, из-за которого на панелях MQBA0 с `SW 1703` (`6F0 920 790`, `EV_DashBoardVDDMQBA0`) между повторными попытками одного и того же шаблона `1701` отправлялся лишний `11 02` (`KeyOffOnReset`), а при реальной смене шаблона `1701 -> 1703` сброс `11 02` пропускался (`#467`).

### 🇬🇧 Changes since RC60

- **17 FPK_E — Direct `CANable / SLCAN` (`slcan` / `canhacker`) `Level 8` pacing and template-switch handling (`#467`, `#468`):**
  - Widened direct host-paced `Level 8` stream intervals on USB-serial `slcan` / `canhacker` adapters to `(1.25, 2.40, 3.50)` ms with strict post-write spacing (no catch-up compression after Windows `usbser.sys` write stalls), preventing periodic 6–8-frame cluster broadcast bursts (`~2.2–2.3 ms` at `500 kbit/s`) and `1 ms` USB Full-Speed SOF framing from overflowing or reordering frames across the 3 `STM32 bxCAN` TX mailboxes (well within the cluster's `~100 ms` inter-frame inactivity budget).
  - Enforced a `7.5 ms` minimum tail gap across the final 4 alternating-ID channel frames (`0x1BFCA2ED` / `0x17FA0E14`) on serial CAN adapters so higher-priority `0x17FA0E14` frames cannot overtake a pending `0x1BFCA2ED` frame in `bxCAN` and `STmin = 5 ms` advertised on `0x17F8140E` (`30 0F 05`) is respected (`#468`).
  - Added active non-blocking RX polling (`_slcan_poll_rx`) during the post-stream wait so small VCP driver FIFOs (`stmcdc.sys`, `#467`) do not overflow, plus standalone `\x07` (`BEL`) TX-rejection counting in `_tune_slcan_bus`.
  - Fixed premature restoration of `prof_name = initial_prof_name` before `fpke_verify_level8_control` completed, ensuring `11 02` (`KeyOffOnReset`) is no longer sent between consecutive `1701 -> 1701` pacing retries on MQBA0 `SW 1703` clusters (`6F0 920 790`, `EV_DashBoardVDDMQBA0`) and is properly sent when switching `1701 -> 1703` (`#467`).

## 2.3.0-rc60 — 2026-12-27

> [!IMPORTANT]
> **RC60** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC60** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC59

- **13 ARS4B Radar — сессия VFBL `10 02`, пакетирование ISO-TP `gs_usb` и автопереход в тихий VFBL XCP на `slcan` (`#456`, `#460`, `#461`):**
  - По декомпиляции загрузчика VFBL (`fn_00fb598a` @ `0x00FB598A`) убран вызов `10 01` (`DefaultSession`) из активной `10 02` (`ProgrammingSession`), который вызывал аппаратный сброс MCU прямо перед открытием `launch_gate` (NvM Block 6) на шаге `[5/5]` (`No CAN frame from 0x1BFEBA01 within 1.5s`, `#460`). Теперь VFBL остаётся в `10 02` с периодическим `3E 00` (`TesterPresent`) вплоть до финального `11 01`.
  - Исправлен сбой `No CAN frame from 0x7C1 within 2.0s` при передаче `36 01` (`TransferData`) через `gs_usb` (`#456`): добавлена пауза `0.45 мс` после `FlowControl` (`30 0F 00`, `STmin = 0`) для завершения перевооружения приёмника CAN-TP VFBL (`FUN_00fb7eac`) и шаг `0.35 мс` между `ConsecutiveFrame`, а `_tune_gs_usb_bus` больше не сбрасывает счётчик `pending_echoes` при `1 мс` опросе до возврата эхо-кадра с шины CAN.
  - На последовательных адаптерах `slcan` / `canhacker` операция «Чтение, патч и прошивка» сразу читает дамп в тихом режиме `VFBL` (без ~1400 кадров/с фонового вещания радара), а отдельное чтение `Application` / `DataFlash` автоматически переключается в `VFBL` и продолжает чтение с контрольной точки при потере пакета `XCP UPLOAD (240 Б)` (`#461`). Исправлено защёлкивание `_untagged_read_interrupted` (`Предыдущее чтение прервано`), скрывавшее `Ars4bXcpLockedError` на стоковых прошивках с закрытым XCP (`0396`, `#461`).
- **CAN-адаптеры J2534 PassThru на 64-битной Windows (`#458`):**
  - Добавлено разрешение WOW64-путей `System32\*.dll -> SysWOW64\*.dll` при чтении 32-битной ветки реестра `PassThruSupport.04.04`, фильтрация отсутствующих на диске DLL при поиске адаптеров и перехват `PyInstallerImportError` / `WinError 193` с понятным сообщением о несовпадении разрядности драйвера (32-бит против 64-бит) или отсутствии файла DLL (`#458`).
- **17 FPK_E & 17 Kombi VDD — `Level 8` на `slcan` / MQBA0, опрос катушки на столе и финализация ключей (`#457`, `#459`, `#462`, `#463`, `#465`, `#466`):**
  - На панелях MQBA0 с ПО `SW 17xx / 16xx` (например, `6F0 920 790` `SW 1703`, `EV_DashBoardVDDMQBA0`) исправлен пропуск `22 F187` и перезапись `_last_ident_pn`, приводившие к отправке шаблона `1703` (MQBAB) вместо `1701` (MQBA0) (`#465`); при смене шаблона `.bss` добавлен сброс `11 02` (`KeyOffOnReset`).
  - При подключении к `17 FPK_E` через шлюз `19 J533` аппаратная отправка потока `Level 8` (`BURST-GO` из ОЗУ шлюза) теперь включается и для `slcan` / `gs_usb` / `canhacker`, а на прямом `slcan` расширена сетка таймингов `(0.55, 1.05, 1.60)` мс для предотвращения потери кадров в 3 аппаратных TX-mailbox `bxCAN` во время арбитража с 11-битными кадрами приборки (`#463`, `#465`).
  - Исправлена ошибка `CRC-32 mismatch in EEL 0x0063 sub-block slot 3 key (+0x3E)` при завершении обучения ключей на `17 Kombi` `SW 4191` (`#459`): профили с прямой записью `0xEF00684B` больше не вычитывают `EEL 0x0063` без необходимости, а живое резервирование перед `2E FD E3` проверяет ключевые субблоки `FD11` (`+0x02`, `+0x16`, `+0x2A`) без отказа на вспомогательном слоте `+0x3E`.
  - Для операций со штатной LF-катушкой на столе добавлено автоматическое пробуждение уснувшей панели (`NM` + `0x3C0 KL15=ON`) и повтор `10 03` при таймауте `0x77E`, а сообщения fallback-регистрации в `ODIS Mode 3` уточнены для заводских ключей на стенде без `09 BCM` / радиоканала UHF (`#462`).
  - Для панелей `Kombi VDD` 2018+ с заблокированным чтением ОЗУ `UDS 0x23` после `SA1` (`SW 25xx` `VDDMQBAB`, `SW 046x` `VDDMQBA0`) добавлено предупреждение уже на этапе сканирования шины (`#457`, `#466`), а в CLI добавлена команда `fpke derive-profile --cflash PATH` для офлайн-извлечения адресов `Level 8` из дампа `CodeFlash`.
- **2B ELV (`ST SPC560D`, Marquardt `EV_ELVMarqMQBA0`) (`#464`):**
  - Исправлено отображение объёма памяти `64 KB DFLASH` (вместо `32 KB DFLASH`) при сканировании шины и скорректирован стартовый интервал опроса ОЗУ после `11 02` на прямом стендовом подключении через `slcan` (`#464`).

### 🇬🇧 Changes since RC59

- **13 ARS4B Radar — VFBL `10 02` session handling, `gs_usb` ISO-TP pacing, and `slcan` silent VFBL XCP fallback (`#456`, `#460`, `#461`):**
  - Removed the `10 02 -> 10 01` (`DefaultSession`) transition while staying in VFBL: firmware analysis of `fn_00fb598a` (`0x00FB598A`) confirmed that sending `10 01` in `10 02` triggers an immediate MCU reset, causing `No CAN frame from 0x1BFEBA01 within 1.5s` right before `forge_launch_gate()` at Step `[5/5]` (`#460`). VFBL now stays in `10 02` with periodic `3E 00` keepalives until `11 01`.
  - Fixed `No CAN frame from 0x7C1 within 2.0s` during `36 01` (`TransferData`) over `gs_usb` (`#456`): added a `0.45 ms` post-`FlowControl` turnaround (`STmin = 0`) so VFBL's periodic CAN-TP handler (`FUN_00fb7eac`) rearms RX before `CF #1`, added `0.35 ms` inter-CF pacing on `gs_usb`, and stopped `_tune_gs_usb_bus` from zeroing `pending_echoes` on a `1 ms` poll before wire echoes return.
  - On serial `slcan` / `canhacker` adapters, `Read, patch & flash` now reads directly in silent `VFBL` mode (avoiding ~1,400 frames/s Application radar broadcast traffic), standalone `Application` / `DataFlash` reads automatically switch to `VFBL` and resume from the last checkpoint if an `XCP UPLOAD (240 B)` block drops a frame, and `_vfbl_codeflash_present` clears `_untagged_read_interrupted` on timeout so locked stock `0396` units cleanly raise `Ars4bXcpLockedError` (`#461`).
- **J2534 PassThru adapters on 64-bit Windows (`#458`):**
  - Added WOW64 `System32\*.dll -> SysWOW64\*.dll` resolution for 32-bit `PassThruSupport.04.04` registry entries, flagged missing driver DLLs during adapter discovery, and wrapped `ctypes.WinDLL` to translate `PyInstallerImportError` / `WinError 193` into clear 32/64-bit mismatch and missing-DLL diagnostics (`#458`).
- **17 FPK_E & 17 Kombi VDD — MQBA0 / `slcan` `Level 8` reliability, bench LF coil wake, and key-learning finalization (`#457`, `#459`, `#462`, `#463`, `#465`, `#466`):**
  - Fixed `_read_sw_profile` skipping `22 F187` and clearing pre-seeded `_last_ident_pn` on `SW 17xx / 16xx` (which caused MQBA0 `6F0 920 790` `SW 1703` `EV_DashBoardVDDMQBA0` to send the MQBAB `1703` template instead of `1701`, `#465`), and added a `11 02` (`KeyOffOnReset`) reset when switching `.bss` stream templates.
  - Enabled hardware `J533` RAM-bridge `BURST-GO` streaming behind a gateway across all raw-CAN interfaces (including `slcan`), and widened direct `slcan` `Level 8` frame pacing to `(0.55, 1.05, 1.60)` ms so 11-bit cluster broadcast bursts cannot overflow the 3 STM32 `bxCAN` TX mailboxes (`#463`, `#465`).
  - Fixed `CRC-32 mismatch in EEL 0x0063 sub-block slot 3 key (+0x3E)` when finishing key learning on `17 Kombi` `SW 4191` (`#459`) by reading only the required EEL records on direct-`0xEF00684B` profiles and keeping live `2E FD E3` backup validation focused on the core `FD11` sub-blocks (`+0x02`, `+0x16`, `+0x2A`).
  - Added automatic solo-bench `NM + 0x3C0 (KL15=ON)` wake-and-retry on `10 03` `TimeoutError` across LF coil operations, and clarified `ODIS Mode 3` no-UHF fallback messages so genuine OEM keys on a bench without `09 BCM` / UHF feedback are not mislabeled as aftermarket (`#462`).
  - Added an upfront bus-scan warning for 2018+ `Kombi VDD` firmware that locks `UDS 0x23` RAM reads after `SA1` (`SW 25xx` `VDDMQBAB`, `SW 046x` `VDDMQBA0`, `#457`, `#466`), plus `fpke derive-profile --cflash PATH` for offline `Level 8` RAM address derivation from a `CodeFlash` dump.
- **2B ELV (`ST SPC560D`, Marquardt `EV_ELVMarqMQBA0`) (`#464`):**
  - Updated bus-scan summaries to display `64 KB DFLASH` (instead of `32 KB DFLASH`) on `SPC560D` units and tuned post-`11 02` initial poll guard/pacing on direct solo-bench `slcan` links (`#464`).

## 2.3.0-rc59 — 2026-12-25

> [!IMPORTANT]
> **RC59** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC59** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC58

- **13 ACC Radar (`MRR`) & адаптеры `gs_usb` (`CANable Pro` / `candleLight`) (`#455`):**
  - Исправлена ошибка `flash_sector_drv terminated early at +0x4C0: DTO ff03` при деактивации CP и записи сектора `CodeFlash` на адаптерах `gs_usb` под Windows (`#455`): загрузка flash-драйверов в SRAM переведена на подтверждаемый `XCP DOWNLOAD + BUILD_CHECKSUM` (аналогично `dpdu`), добавлено межфреймовое пакетирование `1.2 мс` для 8-кадровых пачек `0x1BFEBA00`, убраны блокирующие `1 мс` опросы `GsUsbBus.recv(0.0)` при пустой очереди RX, а локальные TX-эхо (`msg.is_rx == False`) фильтруются внутри `_tuned_recv_internal` с пониженным порогом дренирования USB Bulk IN (`12 -> 4`).
- **17 FPK_E — выбор профиля `4197` для не-Audi панелей `SW 5xxx` и автоперебор шаблонов `Level 8` (включая `dpdu` через `J533`):**
  - Панели Škoda / VW / SEAT 10.25" (`3VD`, `3V0`, `5E0`, `6F0`, `2G0` и др., кроме `*920320*`) на прошивках `5xxx` (например, `3VD 920 790 A` `SW 5210` `EV_DashBoardVDDMQBA0`) теперь в первую очередь используют CanTp-ch9 профиль `4197` вместо Audi `5400`.
  - Для непроверенных версий ПО при отказе `UDS 0x23` (`7F 23 33`) добавлен автоматический перебор всех 9 уникальных `.bss`-шаблонов `Level 8` как при прямом подключении к панели, так и через прозрачный RAM-мост `19 J533` на адаптерах `VAS 6154` / `VNCI` (`dpdu`, с автоматической перезагрузкой `burst_frames` в ОЗУ гейтвея).

### 🇬🇧 Changes since RC58

- **13 ACC Radar (`MRR`) & `gs_usb` adapters (`CANable Pro` / `candleLight`) (`#455`):**
  - Fixed `flash_sector_drv terminated early at +0x4C0: DTO ff03` during CP deactivation and `CodeFlash` sector streaming over `gs_usb` on Windows (`#455`): SRAM flash drivers now stage via synchronous ACKed `XCP DOWNLOAD + BUILD_CHECKSUM` (matching `dpdu`), 8-frame `0x1BFEBA00` stream batches are paced at `1.2 ms` per frame without blocking `1 ms` `GsUsbBus.recv(0.0)` polls when the RX stash is empty, and local `msg.is_rx == False` TX echoes are filtered inside `_tuned_recv_internal` with an earlier USB Bulk IN drain threshold (`12 -> 4`).
- **17 FPK_E — `4197` routing for non-Audi `SW 5xxx` clusters and multi-template `Level 8` fallback (including `dpdu` via `J533`):**
  - Non-Audi 10.25" `FPK_E` clusters (`3VD`, `3V0`, `5E0`, `6F0`, `2G0`, etc., excluding `*920320*`) running `5xxx` firmware (such as `3VD 920 790 A` `SW 5210` `EV_DashBoardVDDMQBA0`) now route to CanTp-ch9 profile `4197` first instead of Audi `5400`.
  - Unverified firmware revisions that remain locked (`7F 23 33`) after the primary `Level 8` stream now automatically iterate across all 9 distinct `.bss` stream templates both on direct CAN and over the `19 J533` RAM bridge on `VAS 6154` / `VNCI` (`dpdu`, automatically reloading the gateway bridge applet with the next candidate's `burst_frames`).

## 2.3.0-rc58 — 2026-12-24

> [!IMPORTANT]
> **RC58** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC58** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC57

- **17 Kombi VDD / FPK_E — переобучение родных залоченных ключей в `ODIS Mode 3` (`1C`) на панелях с KESSY (`#435`):**
  - Исправлено ложное отклонение родных ключей автомобиля с ошибкой `"LOCKED to another vehicle"` при `2E 02E1 01` / `2E 02E1 40 01` в `Mode 3` (`#435`): сразу после 6-секундного таймаута `Job 8` (на стенде без KESSY / отклика UHF брелока, `7F 2E 25`) опрос `22 02EE` может сбрасывать бит 7 (`0x80`, возвращая `0x3C` вместо `0xBC`), хотя `Job 6` уже успешно расшифровал `Slot A / Slot B` в ОЗУ. Теперь `Mode 3` всегда криптографически проверяет расшифрованные буферы `Job 6` (`CRC-32(Slot A/B)` против `EEL 0x0068`) для любого залоченного не-в-списке чипа, обнуляет буферы `Slot A/B` после регистрации и сбрасывает маску `failed_uhf_slot_mask` (`EEL 0x0067+0x25`), чтобы в панели не оставалась активной ошибка `B128B00` (реально чужие ключи и CS-only чипы без `Dealer Sync` по-прежнему строго отклоняются).
  - В мастере обучения ключей (`ClusterLearningDialog`) опрос катушки при возврате панели в штатный режим (`mode_family == 2, remaining_keys == 0`) очищает устаревший `_active_coil_learn_mode` / `_coil_progress` на открытом соединении (чтобы последующий запуск `1A` не блокировался ошибкой `"Key learning is already active"`), а чтение `S0 / S1` из ОЗУ не конфликтует с активным счётчиком сессии обучения.

### 🇬🇧 Changes since RC57

- **17 Kombi VDD / FPK_E — `ODIS Mode 3` (`1C`) re-learning of own locked keys on KESSY clusters (`#435`):**
  - Fixed false `"LOCKED to another vehicle"` rejections of the cluster's own locked keys during `2E 02E1 01` / `2E 02E1 40 01` in `Mode 3` (`#435`): immediately after a 6-second `Job 8` LF/KESSY timeout (`7F 2E 25`), `22 02EE` can drop bit 7 (`0x80`, returning `0x3C` instead of `0xBC`) even though `Job 6` already decrypted valid `Slot A / Slot B` plaintext into RAM. `Mode 3` now always verifies live decrypted `Job 6` `Slot A / Slot B` `CRC-32` against `EEL 0x0068` for any unlisted locked transponder, zeroes the `Slot A / Slot B` RAM buffers after registration, and clears `failed_uhf_slot_mask` (`EEL 0x0067+0x25`) so `B128B00` does not remain latched (truly foreign keys and CS-only chips lacking `Dealer Sync` continue to be strictly rejected).
  - In `ClusterLearningDialog`, polling the LF coil after the cluster returns to normal mode (`mode_family == 2, remaining_keys == 0`) now clears stale `_active_coil_learn_mode` / `_coil_progress` state on the persistent link (preventing false `"Key learning is already active"` blocks on `1A`), and `Extract S0 / S1` skips session-progress seeding.

## 2.3.0-rc57 — 2026-12-24

> [!IMPORTANT]
> **RC57** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC57** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC56

- **CAN-адаптеры (`CanHacker`, `gs_usb` / `candleLight`, оригинальный `VAS 6154A` D-PDU) (`#432`, `#434`):**
  - Исправлена регрессия `CanHacker` на Windows при прошивке и многокадровой передаче ISO-TP (`#434`): `ser.write_timeout` больше не переключается между `3.5 с` (`send_frame`), `15.0 с` (`send_batch`) и `1.0 с` (`request`), что исключает вызовы `_reconfigure_port()` (`SetCommState`) в `pyserial` между `FirstFrame`/`FlowControl` и пакетами `ConsecutiveFrame`.
  - Исправлено зависание адаптеров `gs_usb` (`candleLight` / `SH-C30x`) на 65-м кадре TX-потока с ошибкой `The message could not be sent` (`#432`): добавлено автоматическое дренирование USB Bulk IN TX-эхо (`msg.is_rx == False`) при отправке длинных последовательностей кадров с сохранением входящих RX-кадров в FIFO-очереди.
  - Исправлена ошибка `PDUModuleConnect: D-PDU error 0x01` (`VAS6154_ERROR: lock denied`) на оригинальных двухсистемных адаптерах `VAS 6154A` при переключении прошивки VCI в `VW_PDUAPI_27.2`: `_modules()` отслеживает `Status='busy'` (`SuspendingLockSign`) в `VendorModuleName` и дожидается перехода в `Status='available'` (до `65 с` после перезагрузки VCI и `12 с` при обычном открытии), а при постоянной блокировке сторонней службой выдаёт понятное сообщение.
- **09 BCM — официальные профили ОЗУ для `SW 0236` (`cg_0236`) и `SW 0253` (`cq_0253`) (`#357`, `#365`, `#451`):**
  - По заводским прошивкам добавлены и верифицированы профили SRAM для `SW 0253` (`cq_0253`: `5Q0 937 084 CQ / CL / CM / CP`, `5Q0 937 085 BN`, `#451`) и `SW 0236` (`cg_0236`: `5Q0 937 084 CG / CF / CE / CD`, `#357`, `#365`) для чтения ключей `IKA + GFA` и адаптации радиоключей `FFB`.
- **17 FPK_E — шаблон MQBA0 для `6F0 920 790 SW 1703`, фильтрация 8" `FPK Entry` и доводка восстановления DataFlash (`#418`, `#430`, `#450`):**
  - Для панелей платформы MQBA0 (`6F0`, `5F0`, `2G0`, `2GD`, `83A`, `82A`, `81A`) с прошивками `SW 1703 / 1711 / 1691` автоматически выбирается шаблон `.bss` `1701` (как напрямую по CAN, так и через RAM-мост `J533`) с последующим уточнением профиля по стеку и перекрёстным повтором `1703 ↔ 1701` (`#418`, `#430`).
  - Неподдерживаемые 8-дюймовые панели `Digital Cockpit Basic / FPK Entry` (`*920320*`) корректно ограничиваются диагностикой по UDS без запуска `Level 8` потока и моста `J533` (`#450`).
  - В `eel_faci_word_mask` сохранена непрерывность CS24-подтверждённой цепочки `RWP` через отменённые хвостовые записи `DRP` на сырых CPU-read дампах, а после записи блоков DataFlash (`_dflash_write_committed`) повторный вход `_reenter_session_1060` использует ключ `FD11 L7` из восстановленного дампа без вызова `2E FD E3` и бесшовно переходит на штатный `Level 8` поток для завершения верификации.

### 🇬🇧 Changes since RC56

- **CAN Adapters (`CanHacker`, `gs_usb` / `candleLight`, genuine `VAS 6154A` D-PDU) (`#432`, `#434`):**
  - Fixed a Windows `CanHacker` regression during ISO-TP multi-frame transfers and ECU flashing (`#434`): `ser.write_timeout` is kept constant at `3.5 s` across `send()`, `send_batch()`, and post-open `request()` calls so `pyserial` never invokes `_reconfigure_port()` (`SetCommState`) mid-transfer.
  - Fixed `gs_usb` (`candleLight` / `SH-C30x`) stalling on frame #65 of >64-frame TX bursts with `The message could not be sent` (`#432`) by draining USB Bulk IN TX-echo packets (`msg.is_rx == False`) while stashing incoming RX frames in FIFO order.
  - Fixed `PDUModuleConnect: D-PDU error 0x01` (`VAS6154_ERROR: lock denied`) on genuine dual-image `VAS 6154A` interfaces after `VW_PDUAPI_27.2` switches VCI firmware: `_modules()` now monitors `Status='busy'` (`SuspendingLockSign` lease) in `VendorModuleName` and waits for `Status='available'` (up to `65 s` post-update and `12 s` on cold open), reporting a clear busy-lock message if another VCI service holds the device.
- **09 BCM — official SRAM profiles for `SW 0236` (`cg_0236`) and `SW 0253` (`cq_0253`) (`#357`, `#365`, `#451`):**
  - Added firmware-verified SRAM symbol profiles for `SW 0253` (`cq_0253`: `5Q0 937 084 CQ / CL / CM / CP`, `5Q0 937 085 BN`, `#451`) and `SW 0236` (`cg_0236`: `5Q0 937 084 CG / CF / CE / CD`, `#357`, `#365`) for `IKA + GFA` key extraction and `FFB` remote key adaptation.
- **17 FPK_E — MQBA0 `6F0 920 790 SW 1703` template, 8" `FPK Entry` gating, and DataFlash recovery hardening (`#418`, `#430`, `#450`):**
  - Selected the MQBA0 (`1701`) `.bss` CAN-descriptor template for MQBA0 part prefixes (`6F0`, `5F0`, `2G0`, `2GD`, `83A`, `82A`, `81A`) on `SW 1703 / 1711 / 1691` (both direct CAN and via the `J533` RAM bridge) with stack-based profile refinement and `1703 ↔ 1701` cross-template retry (`#418`, `#430`).
  - Cleanly gated unsupported 8-inch `Digital Cockpit Basic / FPK Entry` (`*920320*`) clusters to UDS diagnostics without launching the `J533` bridge or `0x1BFCA2EC/ED` stream (`#450`).
  - Preserved CS24-verified `RWP` ring continuity in `eel_faci_word_mask` across trailing cancelled `DRP` entries on raw CPU-read dumps, and updated post-commit `_reenter_session_1060` recovery to authenticate with the restored backup's `FD11 L7` key without invoking `2E FD E3`, seamlessly transitioning to standard `Level 8` access for readback verification.

## 2.3.0-rc56 — 2026-12-24

### 🇷🇺 Что изменилось после RC55

- **17 FPK_E (`#419`, `#426`, `#427`):** адаптация темпа кадров `slcan` и `STmin`, устойчивость восстановления `FD11 Supplier Level 7` к циклическому перезапуску по `WDTA`, живое сканирование `FEE` и ускоренное резервное чтение после форматирования пула.

### 🇬🇧 Changes since RC55

- **17 FPK_E (`#419`, `#426`, `#427`):** improved `slcan` frame pacing and `STmin` flow control, `WDTA`-resilient `FD11 Supplier Level 7` recovery, live `FEE` scanning, and fast post-format backup reads.

## 2.3.0-rc55 — 2026-12-23

> [!IMPORTANT]
> **RC55** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC55** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC54

- **17 FPK_E — доводка и верификация на эмуляторе RH850 (`qemu-system-rh850`) восстановления DataFlash через `FD11 Supplier Level 7` (`#419`, `#426`, `#427`):**
  - Исправлено переподнятие сессии `10 03 -> 10 60 -> 2E FD 11` при потере `ConsecutiveFrame` / истечении `S3` (`NRC 0x33 / 0x7E / 0x7F`) на адаптерах `slcan` во время предварительного чтения `DataFlash (pre-recovery)` и сохранения уровня `[level_address] = 8`.
  - Учтён аппаратный лимит прошивки RH850 в 3 вызова `2E FD 11 03` на один цикл питания (`[0xFEDF5A1E]`): убраны лишние запросы `FD11 03` при проверке `UDS 0x3D` и повторном входе перед `2E FD 30 00` (с предварительным опросом текущего уровня через `2E FD 11 01`), перебор ограничен максимум 2 ключами, а ожидание `2E FD 11 04` при записи лога входов в NvM-блок `0x7B` увеличено до `28 с`.
  - Форматирование повреждённого пула переведено на штатный `2E FD 30 00` (`R_EEL_CMD_FORMAT` по `0x0000..0xDFFF` с автоматической перезагрузкой МК в чистый пул без зависания `2E FD E3` в `0x78`), фильтрацией пустого пост-форматного `EEL 0x0063` (`FF×15`), перехватом `UdsNegativeResponse` (`7F 27 37`) при переходе на `FD11`, остановкой фонового `R_EEL` через `2E FD 30 42` перед перезаписью пула и безусловным долечиванием расхождений `BCST` на верификации.

### 🇬🇧 Changes since RC54

- **17 FPK_E — RH850 emulator-verified (`qemu-system-rh850`) hardening of `FD11 Supplier Level 7` DataFlash recovery (`#419`, `#426`, `#427`):**
  - Fixed automatic `10 03 -> 10 60 -> 2E FD 11` session re-authentication (including `[level_address] = 8` restoration) upon `slcan` ConsecutiveFrame drops / `S3` timeouts (`NRC 0x33 / 0x7E / 0x7F`) during `DataFlash (pre-recovery)` and backup reads.
  - Respected the RH850 firmware's 3-challenge-per-boot `[0xFEDF5A1E]` limit on `2E FD 11 03`: eliminated redundant `FD11 03` challenges during `UDS 0x3D` probing and pre-format checks (verifying active level via `2E FD 11 01`), capped key attempts to at most 2 per cycle, and extended `2E FD 11 04` `0x78` pending wait to `28 s` for NvM block `0x7B` login-log writes.
  - Switched corrupted pool formatting to `2E FD 30 00` (`R_EEL_CMD_FORMAT` over `0x0000..0xDFFF` with automatic MCU reset onto a clean pool, avoiding pre-reboot `2E FD E3` NvM `0x78` hangs), ignored blank post-format `FF×15` `EEL 0x0063` identifiers during foreign-dump checks, caught `7F 27 37` (`SecurityAccess` time delay) for automatic `FD11` fallback, froze background `R_EEL` writes via in-session `2E FD 30 42` prior to full pool rewrites, and enabled unconditional `BCST` verify-heal across all modified blocks.

## 2.3.0-rc54 — 2026-12-23

> [!IMPORTANT]
> **RC54** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC54** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC53

- **17 FPK_E — устранение повреждения пула EEL при записи DataFlash и восстановление бэкапа через `FD11 Supplier Level 7` (`#419`, `#426`, `#427`):**
  - Из `_is_live_eel_pool_degraded()` убрана ложная проверка сырого CPU-чтения (`raw_live_df`) на `0x55555555` (`EEL_MARK`), срабатывавшая на остаточном заряде стёртых ячеек RV40F и переводившая штатную дозапись `smart_eel_append` (1–2 блока без стирания) в перезапись 175+ блоков `full_blank_checked_diff`.
  - Добавлена когерентная перечитка виртуальных блоков EEL (`_refresh_rotated_eel_vbs`, `cpu_dflash=None`), изменившихся из-за фонового `R_EEL_Handler` между `dflash_before_raw` и аппаратным `Blank-Check`; в `full_blank_checked_diff` сохраняется `BCST = 1` на заводских словах `0xFFFFFFFF` в статическом хвосте `0xE000..0xF7FF` (включая `.BOLO_SHARED` `0xED80..0xEDBF`), заголовки модифицируемых `VB` (`in_vb == 0`) всегда стираются перед записью (`do_erase = True`), а при гонке на верификации блок автоматически перезаписывается с `do_erase = True`.
  - Для панелей с повреждённым пулом EEL (где графический SoC R-Car D1 не стартует и `0x1BFCA2EC` не отвечает `14 02`, либо `27 04` уходит в `7F 27 78`) реализовано полное восстановление бэкапа по `11-bit UDS` `10 60 -> 2E FD 11` (`Supplier Level 7` / `LV7`): добавлены ROM-ключи прошивки `FPK_E` (`FPKE_VIRGIN_ROM_FD11_ID` / `SL7`), разблокировка записи `UDS 0x3D` и `IDAUTH` через штатные сервисные DID `2E FD E3` + `2E FD 30 42` / `2E FD 30 00` (`R_EEL_CMD_FORMAT` по `0x0000..0xDFFF` без затрагивания `0xE000..0xFFFF`), предварительная проверка целостности выбранного `Dflash.bin` до форматирования, сохранение `Dflash_pre_recovery.bin`, принудительная полная запись 64 КБ (`full_blank_checked_diff`), быстрый выход из `27 04` при сбросе сессии `7F 27 78`, отключение холостого перебора 9 профилей ПО и фильтрация эха буфера `3200C8…` в неинициализированных ASCII DID.

### 🇬🇧 Changes since RC53

- **17 FPK_E — prevent EEL pool corruption during DataFlash writes and add `FD11 Supplier Level 7` backup recovery (`#419`, `#426`, `#427`):**
  - Removed the false-positive `raw_live_df` `0x55555555` (`EEL_MARK`) check in `_is_live_eel_pool_degraded()`, which matched ghost floating-gate residue in erased RV40F DataFlash cells on healthy clusters and forced a full physical diff instead of zero-erase `smart_eel_append`.
  - Added coherent per-VB refresh (`_refresh_rotated_eel_vbs`, `cpu_dflash=None`) whenever background `R_EEL_Handler` rotates or appends records between `dflash_before_raw` and `FACI Blank-Check`; preserved factory-programmed `BCST = 1` `0xFFFFFFFF` words across the static `0xE000..0xF7FF` tail (including `.BOLO_SHARED` `0xED80..0xEDBF`), forced `do_erase = True` on modified VB headers (`in_vb == 0`) during full pool rewrites, and added automatic erase-and-reverify healing on non-erasing block races.
  - Added full `11-bit UDS` `10 60 -> 2E FD 11` (`Supplier Level 7` / `LV7`) backup recovery for clusters with a wedged EEL pool (where R-Car D1 does not boot so `0x1BFCA2EC` stays silent, or `27 04` hangs in `7F 27 78`): added `FPK_E` ROM fallback keys (`FPKE_VIRGIN_ROM_FD11_ID` / `SL7`), unlocked `UDS 0x3D` and `IDAUTH` via built-in `2E FD E3` + `2E FD 30 42` / `2E FD 30 00` (`R_EEL_CMD_FORMAT` over `0x0000..0xDFFF`, leaving `0xE000..0xFFFF` intact), added pre-format backup integrity verification and `Dflash_pre_recovery.bin` archival, enforced full 64 KB `full_blank_checked_diff` restore, skipped pointless 9-profile cycling on pre-stream failures, and filtered `3200C8…` UDS TX buffer echoes from uninitialized ASCII DIDs.

## 2.3.0-rc53 — 2026-12-22

> [!IMPORTANT]
> **RC53** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC53** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC52

- **17 FPK_E — переработка определения профилей ПО, профиль `SW 4197` и исправление буферов `0640 / 0620` (`#414`, `#417`, `#419`, `#420`):**
  - Убран слепой дефолтный фоллбэк на профиль Audi `83a`: добавлена `fpke_try_detect_sw_profile(...) -> str | None`, исключена преждевременная подстановка `link.sw_profile` из заглушечного `ident` до опроса `22 F189` / живого стека, снято ограничение по неполному списку парт-номеров для `05xx → 0510` и `06xx → 0640`, учтено разделение префиксов Audi (`83A / 82A / 81A`) и всех платформ VW / Škoda / SEAT (`3V0`, `3VD`, `3GB`, `575`, `5NN`, `6F0`, `6V0`, `2GD`, `5E3` и др.), а также добавлен кросс-фоллбэк `4320 ↔ 4193` для всех прошивок `4xxx`.
  - По аппаратному дампу стека добавлен и отмечен как официально проверенный профиль `SW 4197` для `3V0920790D` (`saved_return = 0xFEDC90A4`, `caller_return = 0x0009C96C`, `caller_r29 = 0xFEDFCC8C`, `#414`).
  - На панелях `17A920890 SW 0640` и `17A920790 SW 0620` scratch-буферы профиля `0640` перенесены в чистый диапазон `0xFEDF3A80..0xFEDF3D9F` (без коллизии со словом фонового RAM-теста по `0xFEDF3E00` и `.bss` `0xFEDF3A00..3A21`), а адрес стека `0xFEDC83A4` добавлен в `alt_saved_returns` для прямого определения за 2 чтения без 40 КБ сканирования (`#417`, `#419`).
- **19 J533 RAM-мост и VAS 6154A (`D-PDU`) — тайминг `BURST-GO`, multi-URID allowlist и синхронизация сессий (`#418`, `#420`, `#421`, `#424`):**
  - В `BURST-GO` апплета моста `J533` базовый межкадровый зазор приведён к `~0.34 мс` (`4800` итераций), а вокруг финальных 4 кадров принудительно выдерживается `>= 1.2 мс` (`18000` итераций) с повторной попыткой при `14 EF` / `7F 23 33`, устраняя переполнение приёмника приборки (`#418`, `#420`).
  - В `dpdu.py` и `bridge.py` интегрирован multi-URID allowlist прайминг CAN1 (`PRIME_ALLOWLIST_PAIRS`, `PRIME_EXT29_FORMAT = 6`, `prime_allowlist()`, `ensure_dpdu_rx_allowlist()`) для `VAS 6154A` (`VW_PDUAPI_27.2`) с автоматическим дописыванием 29-битных фильтров `FPK_E / BCM / MRR / ARS4B / ELV`, сохранением allowlist после `maybe_recycle_tx()` и простоя `>= 30 с`, и стартовой пробой `0x710: 10 03` на холодных CLI-запусках (`#421`).
  - Устранена ложная ошибка `D-PDU адаптер занят другой операцией` при быстром запуске следующей задачи после завершения фонового воркера: `shutdown()` и re-prime после простоя вынесены за пределы глобального лока `_sessions`, добавлено окно ожидания освобождения `OPEN_BUSY_WAIT` и повторная проверка `ensure_ready` после модальных диалогов в GUI (`#424`).
- **13 ACC (`MRR`) и 2B `ELV` — авто-фоллбэк `Bosch STIL 5.6 → FBLv` и честная индикация поддержки (`#415`, `#416`):**
  - В режиме восстановления `13 ACC` на `gs_usb` авто-переход в `Bosch STIL 5.6` проверяет наличие ответов именно от `0x7C1` (`UDS_RX_ID`), игнорируя посторонний фоновый трафик на шине, использует быстрый 5-секундный опрос `10 02` перед авто-STIL и не сбрасывает флаг `STIL` в GUI после `STIL → FBLv` (`#415`).
  - Ранние непроверенные блоки `2B ELV` `5Q0 905 861` (`EV_ELVMarquMQB`) при сканировании шины отображаются как `доступ к памяти не проверен` вместо `полный доступ (DFLASH 32 КБ)` с уточнённым диагностическим пояснением во всех 4 локалях (`#416`).

### 🇬🇧 Changes since RC52

- **17 FPK_E — overhauled SW profile detection, added `SW 4197` profile, and fixed `0640 / 0620` scratch buffers (`#414`, `#417`, `#419`, `#420`):**
  - Eliminated blind default fallbacks to Audi `83a`: added `fpke_try_detect_sw_profile(...) -> str | None`, stopped pre-stamping `link.sw_profile` from placeholder `ident` items before live `22 F189` / stack probing, removed partial-PN restrictions on `05xx → 0510` and `06xx → 0640`, separated Audi prefixes (`83A / 82A / 81A`) from all VW / Škoda / SEAT prefixes (`3V0`, `3VD`, `3GB`, `575`, `5NN`, `6F0`, `6V0`, `2GD`, `5E3`, etc.), and enabled `4320 ↔ 4193` cross-template retry across all `4xxx` firmwares.
  - Added hardware-verified profile `SW 4197` for `3V0920790D` (`saved_return = 0xFEDC90A4`, `caller_return = 0x0009C96C`, `caller_r29 = 0xFEDFCC8C`, `#414`).
  - Relocated `0640` scratch buffers on `17A920890 SW 0640` and `17A920790 SW 0620` to `0xFEDF3A80..0xFEDF3D9F` (avoiding both `.bss` `0xFEDF3A00..3A21` and the cyclic RAM march-test word at `0xFEDF3E00`) and added `alt_saved_returns = (0xFEDC83A4,)` for 2-read stack resolution without a 40 KB stack scan (`#417`, `#419`).
- **19 J533 RAM bridge & VAS 6154A (`D-PDU`) — `BURST-GO` tail pacing, multi-URID allowlist, and session handoff (`#418`, `#420`, `#421`, `#424`):**
  - Updated the `J533` bridge `BURST-GO` loop to `~0.34 ms` base inter-frame spacing (`4,800` loops) with a mandatory `>= 1.2 ms` tail gap (`18,000` loops) around the final 4 channel frames plus automatic retry on `14 EF` / `7F 23 33`, preventing cluster RX overruns (`#418`, `#420`).
  - Integrated multi-URID CAN1 allowlist priming (`PRIME_ALLOWLIST_PAIRS`, `PRIME_EXT29_FORMAT = 6`, `prime_allowlist()`, `ensure_dpdu_rx_allowlist()`) on `VAS 6154A` (`VW_PDUAPI_27.2`) with 29-bit RX allowlist upgrades for `FPK_E / BCM / MRR / ARS4B / ELV`, automatic re-priming after `maybe_recycle_tx()` and `>= 30 s` idle, and cold-CLI `0x710: 10 03` pre-probing (`#421`).
  - Fixed false `D-PDU adapter is busy` errors during back-to-back GUI worker transitions by moving `shutdown()` and idle re-priming outside `_sessions`, adding a bounded cross-thread release grace wait (`OPEN_BUSY_WAIT`), and re-checking `ensure_ready` after modal confirmation dialogs (`#424`).
- **13 ACC (`MRR`) & 2B `ELV` — `Bosch STIL 5.6 → FBLv` auto-fallback and honest capability reporting (`#415`, `#416`):**
  - `can_mrr_flash_frf` recovery on `gs_usb` now tracks actual `0x7C1` (`UDS_RX_ID`) replies rather than global `link.rx_frames` (ignoring stray non-UDS bus traffic), probes `10 02` for `5 s` before automatically engaging `Bosch STIL 5.6`, and preserves the `STIL` toggle in GUI after `STIL → FBLv` (`#415`).
  - Early unverified `2B ELV` `5Q0 905 861` (`EV_ELVMarquMQB`) units now report `memory access unverified` instead of `full access (32 KB DFLASH)` during bus scans, with clarified zero-read diagnostics across all 4 bundled locales (`#416`).

## 2.3.0-rc52 — 2026-12-21

> [!IMPORTANT]
> **RC52** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC52** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC51

- **17 FPK_E — надёжность восстановления заклинившего пула `R_EEL / NvM` при прямом чтении и через D-PDU / J2534:**
  - В `FpkeCanLink.request_uds`, `dpdu.py` и `j2534.py` исправлена маркировка таймаутов `max_pending` после первого `7F xx 78` (`was_pending = True`): прямое «Чтение памяти» без открытого дампа и операции через шлюз по D-PDU / J2534 корректно дожидаются освобождения `Dcm` (`3E 00`) и повторяют `27 03` при `7F 27 21` (`busyRepeatRequest`).
  - В `_is_live_eel_pool_degraded` и `can_fpke_write_dflash` устранена маскировка битых/коллизионных `DRP` в `VB_head` при шуме плавающего затвора `RV40F` (`raw_live_df` + проверка аппаратной маски `BCST` в свободном окне `VB_head`, включая `head_vb` перед `use_smart_noop`), а также дочистка шума плавающего затвора в `dflash_readback` на Step 5.
  - Скан шины в GUI (`can_scan_bus` → `_read_ident_dids`) теперь синхронно с `can_identify` восстанавливает `Dcm` после зависшего `22 F187`, не пропуская остальные DID при обычной разовой потере кадра.
  - Исключена подстановка дефолтного `fallback_sw_profile = "83a"` при пустом паспорте и пропуск `22 F187` на PN-зависимых версиях ПО (`0520`, `0610`, `2400`, `3190`), а при пропущенном `F187` сохранена проверка `F197 / F19E` для отсечения панелей других производителей.
  - В `fpke_establish_level8` добавлен пропуск холостого fast-arm при `22 05 14 == 0x00` и сброс автомата `0x1BFCA2EC` (`06 00...`) перед фоллбэком на `2E F198 / 2E 0514`.
- **17 FPK_E / 17 Kombi / AID12 — защита чистых (virgin) дампов от ложного определения `Kombi SW 2220`:**
  - На пустых записях `EEL 0x0068` (`0xFF * 51` в хвосте) дампы `FPK_E` (`24 Б` `0x0066`) и `Kombi SW 0310+ / AID12` (`22 Б` `0x0066`) больше не принимаются за `Kombi SW 2220` (`17 Б` `0x0066`), сохраняя раздельную запись `partners_mask` (`r68[0x41]`) и `key_transport` (`r68[0x4D]`).
- **2B ELV / 13 MRR — исправления краевых сценариев:**
  - На экране `2B ELV` кэшированный `K_5` больше не переносится между разными блоками с одинаковым номером детали (`3Q0905861B`) без совпадения уникального идентификатора (`FAZIT`, серийного номера или `VIN`).
  - На радарах `13 MRR` проверка зависания в загрузчике `FBLv` (`10 02`) при работе через шлюз по D-PDU / J2534 переведена на аппаратный ISO-TP `request_uds`.

### 🇬🇧 Changes since RC51

- **17 FPK_E — hardened wedged `R_EEL / NvM` pool recovery for direct reads and D-PDU / J2534 sessions:**
  - Fixed `max_pending` timeout propagation after an initial `7F xx 78` across `FpkeCanLink.request_uds`, `dpdu.py`, and `j2534.py` (`was_pending = True`), plus `7F 27 21` (`busyRepeatRequest`) retry handling on `27 03`, so direct reads without an open backup and gateway D-PDU / J2534 sessions reliably wait for `Dcm` idle (`3E 00`).
  - Hardened `_is_live_eel_pool_degraded` and `can_fpke_write_dflash` against real `RV40F` floating-gate noise hiding torn/collided `DRP` entries in `VB_head` (`raw_live_df` `EEL_MARK` stop-point check + post-Blank-Check `BCST` free-gap check including `head_vb` before `use_smart_noop`) and improved Step 5 `dflash_readback` floating-gate cleanup.
  - Updated GUI bus scan (`can_scan_bus` → `_read_ident_dids`) to share `Dcm` `0x78` recovery with `can_identify` while avoiding false triggers on transient single-frame timeouts.
  - Prevented bogus `fallback_sw_profile = "83a"` inference from empty/placeholder `ident` lists, kept `22 F187` probing active for PN-dependent SW versions (`0520`, `0610`, `2400`, `3190`), and preserved ROM-backed `F197 / F19E` non-Continental checks whenever `F187` is skipped.
  - Skipped redundant fast-arm probing when `22 05 14` explicitly returns `0x00` and sent the `0x1BFCA2EC` `06 00...` reset frame if fast-arm falls back to `2E F198 / 2E 0514`.
- **17 FPK_E / 17 Kombi / AID12 — prevented false `Kombi SW 2220` detection on virgin/blank `EEL 0x0068` records:**
  - Virgin `FPK_E` (`24 B` `EEL 0x0066`) and `Kombi SW 0310+ / AID12` (`22 B` `EEL 0x0066`) dumps with `0xFF`-filled `r68[0x4D:]` tails are no longer misclassified as `17 B` `Kombi SW 2220`, preserving separate `r68[0x41]` (`partners_mask`) and `r68[0x4D]` (`key_transport`).
- **2B ELV / 13 MRR — edge-case fixes:**
  - `ElvScreen` now requires a positive unit-unique identifier match (`FAZIT`, serial number, or 17-char `VIN`) rather than `part_number` alone before restoring a cached live `K_5`.
  - `MrrCanLink._is_stuck_in_fblv_without_app` now probes `10 02` via hardware ISO-TP `request_uds` when running over D-PDU / J2534 (`_hw_uds` / `uds_only`).

## 2.3.0-rc51 — 2026-12-21

> [!IMPORTANT]
> **RC51** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC51** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC50

- **17 FPK_E (`5NA920790D SW 1691` и др.) — восстановление панелей с заклинившим пулом `R_EEL / NvM` (`No CAN frame from 0x77E within 6.0s`):**
  - Вход в `Level 8` (`fpke_establish_level8`) сразу после `UDS 27 03 / 27 04` проверяет состояние `DID 0514` прямым чтением из ОЗУ (`UDS 22 05 14` без обращения к `NvM / R_EEL`): если флаг `0514` уже равен `0x01` в ОЗУ после стартового `NvM_ReadAll` (или обнаружена блокировка очереди `NvM`), запись `2E F198` и `2E 0514 01` пропускается полностью и сразу выполняется `EC arming` (`0x1BFCA2EC → 14 02`), исключая бесконечное зависание `Dcm` в `7F 2E 78` (`ResponsePending`).
  - При автоопределении профиля ПО сначала опрашивается `22 F189` (чтение версии ПО из `CFlash` без `EEL 0x45`); при известном профиле из открытого бэкапа (`fallback_sw_profile`) запрос `22 F187` (`NvM_ReadBlock`) пропускается, исключены повторные опросы `F187` в `10 03` / `10 60`, а для on-demand EEL DID добавлен лимит ожидания `0x78` (`max_pending`) с синхронизацией освобождения `Dcm` по `3E 00`.
  - В «Проверке связи с блоком» / сканировании шины на `FPK_E` при зависании `22 F187` в `0x78` программа дожидается освобождения `Dcm` и пропускает остальные on-demand EEL DID, сохраняя чтение `F189`, `F197`, `F190`, `F19E`, `F1A2` и `0600`.
  - В `can_fpke_write_dflash` добавлена автодетекция повреждённого live-пула `EEL` (`_is_live_eel_pool_degraded`) и ускорен джиттер-повтор при кратковременном `FACI BUSY` (`FENTRYR != 0`): даже при обычной записи правок из открытого дампа («Записать в блок») на панели с повреждённым `VB_head` запись автоматически переключается с `smart_eel_append` на полный `full_blank_checked_diff`, стирает повреждённые блоки, восстанавливает пул `EEL` и перезапускает панель через `SWRESA`.

### 🇬🇧 Changes since RC50

- **17 FPK_E (`5NA920790D SW 1691`, etc.) — CAN recovery for clusters with a wedged `R_EEL / NvM` DataFlash pool (`No CAN frame from 0x77E within 6.0s`):**
  - `fpke_establish_level8` now probes `UDS 22 05 14` (pure RAM read of `[0xFEDED15D]` without touching `NvM / R_EEL`) right after `27 03 / 27 04`: when `DID 0514` is already `0x01` in RAM from boot `NvM_ReadAll` (or `NvM` is flagged busy), ContiTool skips `2E F198` and `2E 0514 01` completely and proceeds directly to `EC arming` (`0x1BFCA2EC → 14 02`), avoiding `7F 2E 78` (`ResponsePending`) `NvM_WriteBlock` hangs.
  - SW profile probing queries ROM-backed `22 F189` first, skips `22 F187` (`NvM_ReadBlock` on `EEL 0x45`) whenever the backup-inferred `fallback_sw_profile` already matches, avoids redundant re-probing in `10 03` / `10 60`, and bounds `0x78` pending waits via `max_pending` + `3E 00` `Dcm` idle synchronization.
  - Direct `FPK_E` identification (`can_identify`) now recovers `Dcm` after an on-demand EEL DID (`F187`) stalls in `0x78` and skips remaining on-demand EEL DIDs so `F189`, `F197`, `F190`, `F19E`, `F1A2`, and `0600` still report cleanly.
  - `can_fpke_write_dflash` now detects degraded/collided live `EEL` pools (`_is_live_eel_pool_degraded`) and uses fast jittered `FACI BUSY` (`FENTRYR != 0`) polling, automatically upgrading differential writes (`smart_eel_append`) to `full_blank_checked_diff` to erase and heal collided virtual blocks before `SWRESA` reset.

## 2.3.0-rc50 — 2026-12-21

> [!IMPORTANT]
> **RC50** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC50** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC49

- **17 FPK_E (`5NA920790D`, `565920790A` SW `1691` и др.) — устранена ошибка `42555359` (`FACI BUSY`) в конце записи `DataFlash`:**
  - После записи блоков в `DataFlash` убран лишний третий полночиповый аппаратный `FACI Blank-Check` всех `64 КБ` перед перезагрузкой `SWRESA`: очистка контрольного чтения `dflash_readback` от шума плавающего затвора теперь выполняется мгновенно по уже снятой аппаратной маске `live_mask` и свежим маскам верифицированных `128`-байтных страниц `rb_mask`, исключая конфликт с фоновым `R_EEL_Handler` до перезапуска панели.
  - Лимит ожидания освобождения контроллера `FACI` (`FENTRYR != 0` / `BUSY`) при фоновом обслуживании пула `R_EEL_Handler` увеличен с `8` до `48` попыток.
- **17 FPK_E — восстановление и вход в `Level 8` при пустых live-идентификаторах (`F187 / F189`) и ответе `7F 27 7F`:**
  - Между повторными попытками отправки потока и при получении `7F 27 7F` / `7F 27 22` на `UDS 27 03` (после `11 01 ECUReset` или после проверки сессии `10 60`) добавлен автоматический возврат сессии `10 01 → пауза → 10 03 → повтор 27 03` с ожиданием завершения холодного старта из `BOLO`, а пауза перед перебором резервных профилей после `11 01` увеличена с `0.3 с` до `>= 3.5 с`.
  - Для `slcan` / `canhacker` добавлена третья попытка отправки потока на родном профиле с мягким интервалом `(0.50, 0.75, 1.05 мс)` до сброса блока.
  - Операции «Чтение памяти» и «Чтение области» при пустых `22 F187 / F189` на живой приборке сохраняют профиль ПО из открытого дампа/вкладки вместо сброса на дефолтный `83a`.
- **17 FPK_E (`SW 1691`) — официальный статус поддержки:**
  - Прошивка `SW 1691` (`5NA920790D`, `5NA920790`, `565920790A`, `565920790`) добавлена в список официально проверенных `FPK_E` без ложного предупреждения о непроверенном доступе `Level 8`.

### 🇬🇧 Changes since RC49

- **17 FPK_E (`5NA920790D`, `565920790A` SW `1691`, etc.) — fixed `42555359` (`FACI BUSY`) failure at the end of `DataFlash` writes:**
  - Eliminated the redundant third full-chip `64 KB` hardware `FACI Blank-Check` pass after writing `DataFlash` blocks before `SWRESA` reset: floating-gate noise in `dflash_readback` is now cleaned immediately from the pre-write hardware `live_mask` combined with the freshly verified `128`-byte page masks (`rb_mask`), avoiding `R_EEL_Handler` `FENTRYR` contention while RAM pointers await `SWRESA`.
  - Increased transient `FACI BUSY` (`FENTRYR != 0`) retry tolerance during background `R_EEL_Handler` pool maintenance from `8` to `48` attempts.
- **17 FPK_E — `Level 8` recovery when live `F187 / F189` DIDs are blank or `27 03` returns `7F 27 7F`:**
  - Added automatic `10 01 → pause → 10 03 → retry 27 03` UDS session recovery on `7F 27 7F` / `7F 27 22` and between stream retries (handling cold-boot transitions out of `BOLO` after `11 01 ECUReset` and transitions out of `10 60`), and increased post-`11 01` profile-fallback wakeup from `0.3 s` to `>= 3.5 s`.
  - Added a third relaxed pacing retry `(0.50, 0.75, 1.05 ms)` on `slcan` / `canhacker` before resetting the cluster.
  - Full-memory and single-region reads now retain the SW profile inferred from the open dump/tab when live `22 F187 / F189` DIDs return blank instead of falling back to `83a`.
- **17 FPK_E (`SW 1691`) — official verified status:**
  - Added `SW 1691` (`5NA920790D`, `5NA920790`, `565920790A`, `565920790`) to `FPKE_VERIFIED_SW_VERSIONS` / `FPKE_VERIFIED_PART_NUMBERS`.

## 2.3.0-rc49 — 2026-12-21

> [!IMPORTANT]
> **RC49** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC49** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC48

- **17 FPK_E (`17A920890 SW 0640`, `17A920790 SW 0620`) — исправлены сбои чтения `Extra Area`, `Blank-Check`, `UFlash` и `BFlash` (#407, #409):**
  - На приборках VW `17A` с профилем `0620 / 0640` фоновая задача прошивки циклически обновляет массив статуса в `.bss` по адресам `0xFEDF3A00..0xFEDF3A21`, куда попадало начало временного буфера вспомогательных процедур чтения. Рабочее окно буферов профиля `"0640"` перенесено в свободную область ОЗУ `0xFEDF3B00..0xFEDF3E20`, а `SW 0620` и `17A920890` / `17A920890A` добавлены в список официально проверенных `FPK_E`.
- **Адаптеры `CANable candleLight` (`gs_usb`) на Windows — устранена ошибка `No backend available` (#406):**
  - В Windows-зависимости и standalone-сборку PyInstaller включена библиотека `libusb-1.0.dll`, перед сканированием и открытием `gs_usb` автоматически инициализируется бэкенд `usb.backend.libusb1`, а автопоиск `gs_usb` дополнительно поддерживает фоллбэк на автоопределяемый бэкенд PyUSB (`WinUSB` / `python-can 4.7.0`).
- **17 FPK_E / 17 Kombi — синхронизация маски обучения партнёров `EEL 0x0066[0x10]` при активации `2B ELV`:**
  - При прописывании `IDp` защёлки `ELV` (и других партнёров WFS5) в дампе приборки (`FPK_E`, `Kombi SW 0310 / 4270`, `Kombi SW 2220`) автоматически сбрасывается соответствующий бит в `EEL 0x0066[0x10]` (`learning_partners_mask`), чтобы прошивка приборки не сбрасывала флаг `id_ok` при ответе `0x01A` от уже адаптированной защёлки; при очистке `IDp` в `FFFF` бит выставляется обратно в `1` для автообучения virgin-блока.
- **2B ELV ST SPC560D (`3Q0905861B` и др.) — сохранение подобранного `K_5` перед `Virginize` и улучшение захвата из RAM по `slcan` (#402):**
  - Ключ `ELV CS` (`K_5`), подобранный через `UDS 22 02F9` в WFS5-калькуляторе синхры или при `Read IDp`, теперь автоматически передаётся и кэшируется в экран `2B ELV` (`Current K_5`) — как до открытия блока со скана шины, так и между повторными чтениями дампа того же блока; в плашку индивидуального `seed10` на экране ELV добавлена прямая кнопка **«Подобрать K_5 по CAN (22 02F9)»**.
  - В `_verify_live_02f9()` добавлено повторное чтение свежих `02ED / 02EE / 02E0 / 02F9` после серии ресетов `11 02` (если байт статуса слейвов `02EE` изменился при перезапуске), а для `slcan` увеличен бюджет выборок RAM-захвата с чередованием обоих staging-слотов и пропуском лишних ресетов по известному `VIN`.
- **17 FPK_E / 17 Kombi / AID12 — редактируемые поля `Status` (5 Б) и `Config` (6 Б), калькулятор `S0 / S1 → CS`, поддержка `5G1920891B` и стендовые улучшения (#276, #400, #401, #403, #410):**
  - На вкладку **Иммо** приборных панелей (`FPK_E`, `Kombi / AID12`, `MQB-IMMO.bin` 189 Б) добавлены редактируемые поля **`STATUS (5 Б)`** (`10 HEX`) и **`CONFIG (6 Б)`** (`12 HEX`) с двусторонней live-синхронизацией с `Power Class`, `Key Reader` (`Local Coil` / `KESSY over CAN`) и чекбоксами привязанных блоков (`ECU`, `TCU`, `ELV`).
  - В WFS5-калькулятор синхры добавлены прямое редактирование полей `S0` и `S1` и кнопка **«Из S0 / S1...»** для мгновенного расчёта всех `CS` блоков (`ECU`, `TCU`, `ELV`, `OCU`, `MSG_2`) даже без дампа приборки, а также автоподстановка вычитанных `S0 / S1` при открытии калькулятора из мастера катушки LF.
  - Панель `5G1920891B` (`SW 4191`, плюс `5G1920891` / `5G1920891A`) добавлена в список официально проверенных `SL 7 Kombi`.
  - При записи `DataFlash` на `SL 7 Kombi` обновление живых 12-байтных слотов памяти ошибок `Dem` (`EEL 0x0047..0x005E`) активными стендовыми DTC теперь логируется предупреждением и не срывает финальный перезапуск `UDS 11 02`.
  - При отказе `7F 22 22` на `DID 02E5..02EC` во время обучения ключей через шлюз `J533` выводится точная диагностика отсутствия статуса `Кл.15` (`0x3C0`) на шине приборки.
- **13 ACC Radar (`MRR`) — определение зависания в загрузчике `FBLv` без приложения (#405):**
  - Если радар отвечает только на паспорт бутлоадера и отклоняет `27 03` и все рабочие DID приложения (`0902`, `0600`, `03DE`, `F197`), ContiTool явно сообщает, что блок находится в режиме загрузчика `FBLv` и требует прошивки `FRF / ODX`, вместо сообщения про неподдерживаемый `DID 0x0902`.

### 🇬🇧 Changes since RC48

- **17 FPK_E (`17A920890 SW 0640`, `17A920790 SW 0620`) — fixed `Extra Area`, hardware `Blank-Check`, `UFlash`, and `BFlash` reads (#407, #409):**
  - On VW `17A` clusters using profile `0620 / 0640`, a periodic firmware task updates a `.bss` status array at `0xFEDF3A00..0xFEDF3A21`, overlapping the start of the temporary helper workspace. Relocated profile `"0640"` workspace buffers into clean unused RAM (`0xFEDF3B00..0xFEDF3E20`) and added `SW 0620` and `17A920890` / `17A920890A` to the officially verified `FPK_E` list.
- **`CANable candleLight` (`gs_usb`) on Windows — fixed `No backend available` (#406):**
  - Bundled `libusb-1.0.dll` in Windows dependencies and standalone PyInstaller archives, automatically primed `usb.backend.libusb1` before scanning or opening `gs_usb` interfaces, and added PyUSB `usb.core.find` discovery fallback for `WinUSB` / `python-can 4.7.0`.
- **17 FPK_E / 17 Kombi — `EEL 0x0066[0x10]` (`learning_partners_mask`) synchronization when activating `2B ELV`:**
  - Writing a non-blank partner `IDp` (such as `2B ELV`, bit `0x20`) on `FPK_E` and `Kombi` (`SW 0310 / 4270` and `SW 2220`) now clears the corresponding bit in `EEL 0x0066[0x10]` so cluster firmware does not clear `id_ok` on `0x01A` responses from an already-adapted ELV, while clearing `IDp` to `FFFF` re-enables the bit for virgin slave auto-learning.
- **2B ELV ST SPC560D (`3Q0905861B`, etc.) — preserved recovered `K_5` for `Virginize` and tuned `slcan` RAM staging capture (#402):**
  - `ELV CS` (`K_5`) recovered via `UDS 22 02F9` in the WFS5 Sync Calculator or during `Read IDp` now automatically propagates to and persists in `ElvScreen` (`Current K_5`) both before opening the unit from a bus scan and across subsequent DataFlash reads of the same unit; added a direct **Recover K_5 over CAN (22 02F9)** button to the custom-`seed10` callout on `ElvScreen`.
  - `_verify_live_02f9()` now refreshes cached `02ED / 02EE / 02E0 / 02F9` DIDs after `11 02` resets when slave status changes on reboot, and `slcan` RAM capture now uses a larger reset budget, alternates staging slots, and avoids spending early resets on already-known `VIN` bytes.
- **17 FPK_E / 17 Kombi / AID12 — editable Immo `Status` (5 B) & `Config` (6 B), `S0 / S1 → Module CS` calculator, `5G1920891B` support, and bench improvements (#276, #400, #401, #403, #410):**
  - Added editable **`STATUS (5 B)`** (`10 HEX`) and **`CONFIG (6 B)`** (`12 HEX`) fields on the cluster **Immo** tab (`FPK_E`, `Kombi / AID12`, 189-byte `MQB-IMMO.bin`) with live two-way sync to `Power Class`, `Key Reader` (`Local Coil` / `KESSY over CAN`), and partner checkboxes (`ECU`, `TCU`, `ELV`).
  - Made `S0` and `S1` directly editable in the WFS5 Sync Calculator and added a **From S0 / S1...** dialog to derive all partner module CS keys (`ECU`, `TCU`, `ELV`, `OCU`, `MSG_2`) standalone without a cluster dump, plus automatic pre-fill from cached LF-coil `S0 / S1`.
  - Added `5G1920891B` (`SW 4191`, plus `5G1920891` / `5G1920891A`) to `KOMBI_VERIFIED_PART_NUMBERS` (`SL 7`).
  - `SL 7 Kombi` post-write verification now warns instead of aborting before `UDS 11 02` when live 12-byte `Dem` fault-memory slots (`EEL 0x0047..0x005E`) are updated by active bench DTCs during readback.
  - Added an explicit `KL15 OFF` (`0x3C0`) diagnostic when `DID 02E5..02EC` return `NRC 0x22` on bench behind a `J533` Gateway.
- **13 ACC Radar (`MRR`) — detected radar stuck in `FBLv` bootloader without a running application (#405):**
  - When a radar answers bootloader passport DIDs while rejecting `27 03` and all application DIDs (`0902`, `0600`, `03DE`, `F197`), ContiTool now reports that the unit is in `FBLv` bootloader mode and needs a valid `FRF / ODX` flash instead of raising an `0x0902` adaptation error.

## 2.3.0-rc48 — 2026-12-19

> [!IMPORTANT]
> **RC48** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC48** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC47

- **09 BCM (`5Q0937085CC`, `5Q0937085BS` и др. MPC5607B) — устранено зависание UDS (`Dcm` `NRC 0x78`) на столе при выключенном KL15 (#399, #387, #379, #380, #382):**
  - В прошивке BCM задача криптостека KS/CP (`FUN_000C24B6`) выполняется только при активном состоянии Vector NMH (`< 2`). Из пассивного опроса `BCM_STATUS_DIDS` (`Reading 09 BCM data`) убраны асинхронные `0x02E0` и `0x02F9`, которые при `NMH == ReadySleep` намертво блокировали `Dcm` в `ResponsePending` и ломали чтение DTC, NvM и последующую запись ключей CP.
  - В `BCM_KOMFORT_WAKE_FRAMES` добавлен реальный MQB-кадр Vector NMH `0x1B000010` (фильтры `MB 55/56` `0x1B000000..FF`).
  - Перед записью ключей CP (`can_bcm_write_keys`) добавлена предварительная проверка состояния `KL15` (по `0x3C0` на прямом Komfort CAN или синхронному `22 1992` через J533): при выключенном `KL15` выполняется один штатный `UDS 11 01 HardReset` до первой записи `2E 00BE / 00BD`, открывая свежее 4-секундное активное окно `RepeatMessage`. При таймауте `22 02F9` выдаётся понятная диагностика на всех языках (`ru / en / tr / zh`).
- **2B ELV ST SPC560D (`3Q0905861B/C/D/E/...`, `36/46 CRC`) — исправлен сброс в Virgin (`2E 02E2`) и адаптация при неизвестном `seed10` Shadow Flash:**
  - В `_backup_and_resolve_current_k5()` для `can_elv_virginize()`, `can_elv_adapt()` и `can_elv_read_idp()` подключён приоритетный захват staging-слотов RAM (`_try_recover_encrypted_eeh_from_ram`) с прицельным чтением Блока 3 (`K_5`) и проверкой CRC-32 / `22 02F9`.
  - В GUI экрана ELV операции «Сброс ELV в Virgin (2E 02E2)», «Адаптация» и «Сброс IDac» теперь автоматически подхватывают уже восстановленный и подтверждённый `K_5`, а обновление экрана больше не перезатирает программно заполненные поля черновика.
- **17 FPK_E — редактор семейства автомобиля и калибровки топливного бака (Partition 2 Dataset):**
  - Добавлена вкладка **«Модель и бак»** на экране приборной панели FPK_E (и CLI-команды `fpke dataset-inspect` / `dataset-edit`): смена семейства авто (`EEL 0x3B`), кузова / 3D-анимации и активного слота (`EEL 0x30`, `EEL 0x3A`), встроенные заводские пресеты (например `Superb 3VD920790 → Octavia 5E0920790A`), импорт из донорских `DFlash.bin` / `Data_2.bin` / `.odx` (с поддержкой AES-128-CBC) и редактор калибровки датчиков/шкалы бака (`Ом ↔ литры`, 8 делений, резерв) с автоматическим пересчётом `CRC-16` без перепрошивки всей приборки и без затрагивания иммо, пробега и `EEL 0x44`.
  - Для смены семейства/кузова требуется `Cflash.bin` этой приборки (доступны кнопки «Считать CFlash с приборки» и «Загрузить Cflash.bin…» прямо на вкладке): размерность ROM-таблицы и таблица слотов бака извлекаются динамически из кода прошивки, список моделей и пресеты фильтруются по марке блока (с экспертным переключателем всех строк), а для 32-слотовых приборок (Audi `83A` и др.) корректно отображаются `Byte 18` / `Byte 2`, все 32 слота (включая `#31` длиной 201 Б) и предупреждение о пустом активном слоте; добавлена поддержка `EEL 0x3B` длиной 152 Б (`Q2` / `Tiguan`).
- **Журнал сессий (`session_log`) — стабильная ротация `can_trace.jsonl`:**
  - Исправлена гонка при ротации пакета записей CAN-трассы на границе `CAN_ROTATE_BYTES`.

### 🇬🇧 Changes since RC47

- **09 BCM (`5Q0937085CC`, `5Q0937085BS`, and other MPC5607B units) — fixed UDS `Dcm` deadlock (`NRC 0x78`) on bench with KL15 OFF (#399, #387, #379, #380, #382):**
  - On MPC5607B BCM firmware (`FUN_000BC35A`), the KS/CP crypto engine (`FUN_000C24B6`) only runs while Vector NMH is active (`< 2`). Removed asynchronous `0x02E0` and `0x02F9` from passive `BCM_STATUS_DIDS` (`Reading 09 BCM data`) so bench reads with KL15 OFF no longer wedge `Dcm` in `E_PENDING / NRC 0x78` and break DTCs, NvM slots, and subsequent CP key writes.
  - Added the real MQB Vector NMH wakeup frame `0x1B000010` (`MB 55/56` `0x1B000000..FF`) to `BCM_KOMFORT_WAKE_FRAMES`.
  - Added a pre-write KL15/NMH check in `can_bcm_write_keys()` (via live `0x3C0` on direct Komfort CAN or synchronous `22 1992` via J533 gateway): when KL15 is OFF, ContiTool performs a single clean `UDS 11 01 HardReset` before `2E 00BE / 00BD` to open a fresh 4-second `RepeatMessage` window, and surfaces a clear localized KL15/NMH diagnostic if `22 02F9` still times out.
- **2B ELV ST SPC560D (`3Q0905861B/C/D/E/...`, `36/46 CRC`) — fixed Virginize (`2E 02E2`) and adaptation with unknown Shadow Flash `seed10`:**
  - Wired targeted RAM staging-slot capture (`_try_recover_encrypted_eeh_from_ram`, Block 3 / `K_5` with CRC-32 & live `22 02F9` verification) as the primary path inside `_backup_and_resolve_current_k5()` for `can_elv_virginize()`, `can_elv_adapt()`, and `can_elv_read_idp()`.
  - Fixed the ELV GUI screen so Virginize, Adaptation, and IDac reset automatically reuse an already-verified RAM-recovered `K_5`, and prevented `_refresh_all()` from clobbering programmatically populated draft fields.
- **17 FPK_E — Vehicle Family & Fuel Tank Calibration Editor (Partition 2 Dataset):**
  - Added the **Vehicle & tank** tab on the FPK_E cluster screen (plus CLI `fpke dataset-inspect` / `dataset-edit` commands) to switch vehicle family (`EEL 0x3B`), body derivative / 3D car animation and active tank slot (`EEL 0x30`, `EEL 0x3A`), apply built-in factory presets (e.g. `Superb 3VD920790 → Octavia 5E0920790A`), import from donor `DFlash.bin` / `Data_2.bin` / `.odx` (with AES-128-CBC decryption), and edit sensor/gauge tank calibration curves (`Ω ↔ L`, 8-bar thresholds, reserve) with automatic `CRC-16` recalculation — avoiding multi-hour full cluster reflashes while leaving immobilizer, odometer, and `EEL 0x44` untouched.
  - Family/body edits now require the cluster's `Cflash.bin` (with direct **Read CFlash from cluster** / **Load Cflash.bin…** buttons right on the tab): ROM table dimensions and tank FEE IDs are extracted dynamically from firmware code, carline choices and presets are filtered by cluster VAG brand (with an expert toggle for all ROM rows), 32-slot clusters (Audi `83A`, etc.) properly surface `Byte 18` / `Byte 2`, all 32 slots (including 201 B Slot #31), and empty-slot warnings, and 152-byte `EEL 0x3B` layouts (`Q2` / `Tiguan`) are recognized cleanly.
- **Session logger (`session_log`) — deterministic `can_trace.jsonl` rotation:**
  - Fixed a race condition where burst CAN trace batches crossing `CAN_ROTATE_BYTES` on the first write could skip segment rotation.

## 2.3.0-rc47 — 2026-12-19

> [!IMPORTANT]
> **RC47** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC47** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC46

- **Чтение и восстановление зашифрованных блоков EEH (Блоки 2, 3, 4, 5) из staging-буферов RAM на ST SPC560D ELV (`3Q0905861B/C/D/E/...`, `2Q0905861B/C/D/E/...`) при неизвестном `seed10` Shadow Flash.** При чтении `64 КБ Data Flash` заблокированного блока ContiTool автоматически снимает открытые чанки в окне `EEH_ReadAll` после `UDS 11 02` и проверяет их по незашифрованным CRC-32 трейлерам и живой подписи `22 02F9`:
  - Исправлен расчёт `active_inflight` после паузы загрузчика (стример держит шаг `~0.86 мс` вместо залипания на `2.8 мс`), добавлен ранний выход после завершения зашифрованных блоков и фильтрация сырых шифротекстов и незашифрованных CRC-трейлеров.
  - Добавлен двухпроходный сборщик с защитой от коллизий с открытыми записями (в частности `Block 2 +0x00 == Block 33 +0x00 == 00000000000000FF` на заводских дампах) и пропуск `Block 0` (идентификация уже читается по UDS) для предотвращения переполнения перебора.
  - Добавлен динамический автопоиск staging-буферов в SRAM SPC560D (`_locate_spc_eeh_ram_scratch` по `Block 33` / парному `Block 8`), чтобы захват из RAM работал и при сдвиге `.bss` в ревизиях `SW 0021 / 0040 / 3Q0905861D+`.
  - Сохранена честная отчётность CRC по файлу `.bin` (предупреждение Shadow Flash остаётся видимым при неизвестном `seed10`), а восстановленные из RAM открытые блоки (`K_5`, `IDp`, `IDac`, счётчики Блока 2) сохраняются в `elv_spc_report.json` и повторно проверяются по CRC-32 при открытии отчёта в GUI.
- **Расширена и уточнена идентификация ELV семейства `3Q0905861*` / `2Q0905861*`.** `3Q0905861A` добавлен в Renesas V850 (`EV_ELVMarquMQBB`, SW `0032`), все ревизии `3Q0905861B/C/D/E/...` и `2Q0905861B/C/D/E/...` автоматически определяются как ST SPC560D с блокировкой V850-чтения `0xFCFF8000` даже без `F19E`, исправлен ложный конфликт при базовом HW-номере `F191 = 3Q0905861` рядом с `F187 = 3Q0905861B/C/D/...` и обновлены переводы `ru / en / tr / zh`.

### 🇬🇧 Changes since RC46

- **RAM Staging-Slot Recovery for AES-Encrypted EEH Blocks (Blocks 2, 3, 4, 5) on ST SPC560D ELV (`3Q0905861B/C/D/E/...`, `2Q0905861B/C/D/E/...`) with Unknown Shadow Flash `seed10`.** During `64 KiB Data Flash` readout on locked SPC560D units, ContiTool captures per-offset plaintext candidates from the EEH staging buffers in the post-`UDS 11 02` boot window and verifies each recovered block against its stored CRC-32 trailer plus live `22 02F9` MAC:
  - Fixed `active_inflight` pacing after the ~55 ms bootloader silence (maintaining `~0.86 ms` streaming instead of getting stuck at `2.8 ms`), added high-entropy post-encrypted early exit, and filtered raw on-flash ciphertexts and unencrypted record CRC trailers.
  - Added two-pass collision-safe assembly so real-dump payload collisions (such as `Block 2 +0x00 == Block 33 +0x00 == 00000000000000FF`) still recover cleanly, and skipped `Block 0` (already read live via UDS) to avoid combinatorial overflow.
  - Added dynamic SPC560D SRAM staging-slot auto-location (`_locate_spc_eeh_ram_scratch` via resting `Block 33` / twin `Block 8`) so RAM recovery continues to work if `.bss` shifts in `SW 0021 / 0040 / 3Q0905861D+`.
  - Preserved honest on-flash DFLASH CRC status (keeping the Shadow Flash callout visible while `seed10` is unknown), persisted RAM-captured plaintexts in `elv_spc_report.json`, and re-verified them against the sibling `.bin` CRC-32 trailers on GUI reload without losing `K_5`, `IDp`, `IDac`, or Block 2 counters.
- **Expanded `3Q0905861*` / `2Q0905861*` ELV Variant Identification.** Added `3Q0905861A` as Renesas V850 (`EV_ELVMarquMQBB`, SW `0032`), recognized all `3Q0905861B/C/D/E/...` and `2Q0905861B/C/D/E/...` suffixes as ST SPC560D (blocking V850 `0xFCFF8000` reads even without `F19E`), resolved false variant conflicts when `F191` carries base HW PN `3Q0905861` alongside a suffixed SPC560D `F187`, and completed `ru / en / tr / zh` translations.

## 2.3.0-rc46 — 2026-12-19

> [!IMPORTANT]
> **RC46** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC46** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC45

- **Исправлена регрессия RC39, из-за которой папки и файлы `17 FPK_E` с `Cflash.bin` (2 МБ) открывались в экране `Kombi` без вкладки «Инженерный загрузчик» (RSA).** `detect_kombi_files()` раньше принимал любой 2/3/4 МБ файл как Kombi `cflash` и любой `*dflash*.json` как отчёт Kombi без проверки содержимого, перехватывая дампы `FPK_E` (`83A`, `5E0`, `5F0`, `6F0`), 2 МБ `Cflash.bin` радаров `13 MRR` и папки `13 ARS4B` с `dflash_state.json`. Добавлена строгая проверка `is_kombi_cflash()` и уточнён `is_fpke_cflash()` (исключены V850E2-прошивки `EV_DashBoardVDDMQBAB`), поправлен приоритет `MainWindow.open_folder()` / `_load_paths()`, а при открытии одиночного `Cflash.bin` от `FPK_E` сразу открывается вкладка **`Инженерный загрузчик`** (`boot` — замена FBL RSA-1024 ключа в DataFlash `0xFF20ED00`, подпись ODX и офлайн-патч BOLO `RSA-Free`).

### 🇬🇧 Changes since RC45

- **Fixed RC39 Regression Where `17 FPK_E` Dump Folders with 2 MiB `Cflash.bin` Opened in `KombiScreen` (Hiding the Engineering Bootloader / RSA Tab).** `detect_kombi_files()` previously matched any 2/3/4 MiB file as Kombi `cflash` and any `*dflash*.json` as a Kombi report without inspecting contents, hijacking `FPK_E` folders (`83A`, `5E0`, `5F0`, `6F0`), standalone 2 MiB `FPK_E` / `13 MRR` `Cflash.bin` dumps, and `13 ARS4B` folders containing `dflash_state.json`. Added strict `is_kombi_cflash()` validation, tightened `is_fpke_cflash()` to reject V850E2 `EV_DashBoardVDDMQBAB` flashes, fixed `MainWindow.open_folder()` / `_load_paths()` routing priority, and auto-selected the **Engineering bootloader** (`boot`) tab when opening a standalone `FPK_E` `Cflash.bin`.

## 2.3.0-rc45 — 2026-12-18

> [!IMPORTANT]
> **RC45** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC45** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC43 / RC44

- **Исправлено ложное определение аналоговых приборок `*920700*` / `*920800*` / `*920900*` (например, Škoda Rapid `5JA920700A`, Fabia `6V0920700`, Polo `6C0920700` / `2G0920700`) как `FPK_E` вместо `17 Kombi VDD`.** В RC39 середины `920700` / `920800` / `920900` попали в общий список FPK_E без привязки к префиксам Audi (`82A920*` / `83A920*`), из-за чего базовые аналоговые V850E2-приборки VW / Škoda / SEAT начали маршрутизироваться в `FPK_E`. Теперь `920700` / `920800` / `920900` считаются FPK_E только для цифровых префиксов Audi `82A920*` / `83A920*` (и MQB-Evo `5H0920*` / `5WA920*` / `8Y0920*`), а базовые аналоговые `VDD`-приборки корректно открываются как `17 Kombi` на `EV_DashBoardVDDMQBAB`, `EV_DashBoardVDDMQBA0` и при пустом `F19E`.
- **Исправлено переобучение родных ключей в `Mode 3` (`Job 6`) на V850E2 `17 Kombi` (#394, #395).** Подтверждено по прошивкам `SW 0310 / 0312 / 2210 / 2220 / 2318 / 4191`, что `Job 6` (выполняется при `Mode 3`) расшифровывает `Slot A / Slot B` в in-place входные буферы (`ram_slot_a_addr - 0x10`, `ram_slot_b_addr - 0x10`), тогда как `Job 7` (`Mode 5`) пишет в `ram_slot_a_addr` / `ram_slot_b_addr`. Теперь проверка `CRC-32(Slot A/B)` и fallback-восстановление `0x9911` проверяют обе пары буферов (с сохранением защиты от полузалоченных CS-only ключей без валидной 32-байтной синхры), а также сохраняют состояние открытого `Mode 3` в GUI при отклонении ключа №1.
- **Защита от записи дефолтного Virgin IKA в поле «Новый IKA» `09 BCM` (#393).** При вводе заводского Virgin-ключа (`0102030405060708090a0b0c0d0e0f10` или `03020304...`) или проверочной AES-константы в `Новый IKA (DID 0x00BE)` операция блокируется с понятной подсказкой ещё до отправки `2E 00BE`, чтобы нельзя было записать мусорный IKA перед `GFA`; кнопка быстрого копирования «Текущий IKA» скрыта для Virgin BCM.
- **Проверка концевика капота (`DID 0x1961`) перед входом в `SL 7` на `17 Kombi` и подсказка по таймауту `27 03` (PR #396, `magna413`).** При работе на автомобиле (через гейтвей) ContiTool опрашивает `22 1961` на `09 BCM` и предупреждает, если капот закрыт (включая подсказку открыть капот при таймауте на `27 03`); при прямом подключении на столе или в режиме `UDS-only` лишний опрос `BCM` пропускается.
- **Включает все изменения RC44** (не публиковался из-за изоляции `QSettings` в Linux CI): принудительное постоянное логирование каждой сессии и сырых CAN-трейсов (`contitool_runs/_logs/<сессия>/`), пункт меню «Справка → Открыть папку логов сессии» и исправление записи аппаратного UDS в `can.jsonl`.

### 🇬🇧 Changes since RC43 / RC44

- **Fixed False `FPK_E` Classification of Base Analog `*920700*` / `*920800*` / `*920900*` Clusters (e.g. Škoda Rapid `5JA920700A`, Fabia `6V0920700`, Polo `6C0920700` / `2G0920700`).** RC39 mistakenly added `920700`, `920800`, and `920900` to the prefix-agnostic FPK_E middle-digit exclusion list intended for Audi A1/Q3 (`82A920*` / `83A920*`). Digital-only prefixes (`82A920`, `83A920`, `5H0920`, `5WA920`, `8Y0920`) are now checked explicitly, and base analog `920600` / `920700` / `920800` / `920900` `VDD` clusters route reliably to `17 Kombi` across `EV_DashBoardVDDMQBAB`, `EV_DashBoardVDDMQBA0`, and missing `F19E`.
- **Fixed V850E2 `17 Kombi` `Mode 3` (`Job 6`) Own-Key Relearn Slot A/B Verification (#394, #395).** Verified against `SW 0310 / 0312 / 2210 / 2220 / 2318 / 4191` firmware that `Job 6` (`Mode 3`) decrypts `Slot A / Slot B` in place at `(ram_slot_a_addr - 0x10, ram_slot_b_addr - 0x10)`, whereas `Job 7` (`Mode 5`) writes `(ram_slot_a_addr, ram_slot_b_addr)`. Live `CRC-32(Slot A/B)` verification and the `0x9911` fallback now inspect both buffer pairs (while still rejecting CS-only keys lacking valid 32-byte sync) and preserve committed `Mode 3` dialog state if Key #1 is rejected.
- **Guarded `09 BCM` `New IKA (DID 0x00BE)` Against Virgin IKA / AES Check Constant (#393).** Writing the factory Virgin placeholder (`01020304...` / `03020304...`) or AES check constant as a new target IKA is now blocked before sending `2E 00BE`, preventing partial writes where `IKA` succeeds and `GFA` rejects; the `Current IKA` quick-fill button is hidden on Virgin BCMs.
- **Bonnet/Hood Contact Preflight (`DID 0x1961`) Before `17 Kombi` `SL 7` & `27 03` Timeout Hint (PR #396, `magna413`).** When accessing `17 Kombi` via the gateway in-car, ContiTool checks `09 BCM` `DID 0x1961` and warns if the bonnet is closed (plus appends a hood-open hint if `27 03` times out), while skipping the check on direct bench harnesses and `UDS-only` mode.
- **Includes all RC44 changes** (RC44 was held back by a Linux CI `QSettings` test-isolation bug, now fixed): always-on per-session & raw CAN logging (`contitool_runs/_logs/<session>/`), **Help → Open session logs folder**, and hardware ISO-TP UDS logging in `can.jsonl`.

## 2.3.0-rc44 — 2026-12-18

> [!IMPORTANT]
> **RC44** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC44** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC43

- **Принудительное постоянное логирование каждой сессии ContiTool (GUI и CLI), включая сырые CAN-трейсы (`contitool_runs/_logs/<сессия>/`).** Каждый запуск программы автоматически создаёт каталог сессии с файлами `session.log` (полный журнал операций, шагов, адаптера, переключений экранов, проверки связи, CAN-терминала, ошибок и traceback), `can_trace.jsonl` (асинхронная запись всех сырых CAN-кадров и полных аппаратных ISO-TP UDS-обменов по `D-PDU` / `J2534` / `CanHacker` / `slcan` / `gs_usb` / `socketcan`, включая `7F xx 78` и ошибки передачи, без задержек горячих CAN-потоков и с автоматической паузой на 200k-фреймовых потоках чтения и 1 мс окне ELV SPC560D) и `meta.json` (метаданные, счётчики и очищенный от ключей `argv`). Реализованы ротация логов (устойчивая к блокировкам файлов на Windows) и автоочистка старых сессий с защитой параллельно запущенных экземпляров.
- **Быстрый доступ к логам и безопасная интеграция в «Отчёт о проблеме».** В меню **Справка** добавлен пункт **«Открыть папку логов сессии»** (переведён на RU / EN / TR / ZH). При формировании ZIP-отчёта активная сессия принудительно сбрасывается на диск; по умолчанию (без галочки «Приложить дампы памяти») в архив попадают только замаскированные `session.log` и `meta.json` (сырые `can_trace*.jsonl` исключаются наряду с `*.can.log`, чтобы не раскрывать ключи и hex-VIN, а при явном прикладывании дампов добавляются с вырезкой head/tail в пределах лимита GitHub).
- **Исправлена запись аппаратного UDS в операционный `can.jsonl` для `17 FPK_E` / `17 Kombi` через `D-PDU` / `VNCI` / `J2534`.** Ранее ветка `_needs_hw_uds()` в `FpkeCanLink.request_uds` не логировала `uds_tx`/`uds_rx`, из-за чего операционный `can.jsonl` оставался пустым (0 байт); теперь заголовки `uds_tx`/`uds_rx`/`uds_err` пишутся напрямую в `can.jsonl` без засорения формата `.can.log`.

### 🇬🇧 Changes since RC43

- **Always-On Per-Session Logging for Every GUI & CLI Launch, Including Raw CAN Traces (`contitool_runs/_logs/<session>/`).** Every run now creates a dedicated session folder containing `session.log` (full program & operation journal, adapter changes, UI navigation, Connection Dialog link checks, CAN terminal summaries, errors, and tracebacks), `can_trace.jsonl` (asynchronous background capture of all raw CAN frames and full hardware ISO-TP UDS PDUs across `D-PDU`, `J2534`, `CanHacker`, `slcan`, `gs_usb`, and `socketcan` — including `7F xx 78` pending and TX/UDS errors — with lock-free suspension during high-rate 200k-frame memory streams and the 1 ms SPC560D ELV polling loop), and `meta.json` (session metadata, counters, and secret-scrubbed `argv`). Includes Windows-lock-resilient log rotation and automatic retention pruning that never touches live sessions of concurrent instances.
- **Quick Log Access & Privacy-Preserving Problem Report Integration.** Added **Help → Open session logs folder** (localized in EN / RU / TR / ZH). `build_report_zip()` flushes the active session before archiving; default public reports (without dumps) include only redacted `session.log` and `meta.json` (excluding raw `can_trace*.jsonl` alongside `*.can.log` so vehicle keys and hex VINs never leak), while reports with dumps explicitly attached include bounded head/tail excerpts of `can_trace*.jsonl` within GitHub's attachment budget.
- **Fixed Hardware ISO-TP UDS Logging in `17 FPK_E` / `17 Kombi` `can.jsonl` on `D-PDU` / `VNCI` / `J2534`.** `FpkeCanLink.request_uds()` previously left per-operation `can.jsonl` empty (0 bytes) on the `_needs_hw_uds()` path; bounded `uds_tx`/`uds_rx`/`uds_err` records are now written directly to `can.jsonl` without polluting the 8-byte `.can.log` frame history.

## 2.3.0-rc43 — 2026-12-18

> [!IMPORTANT]
> **RC43** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC43** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC42

- **Исправлено распознавание радаров `13 ACC ARS4-B` (`2Q0 907 572`), приборок `17 Kombi` и защёлок `2B ELV` в окне выбора адаптера («Проверить связь»).** Ранее `ConnectionDialog._check_ok` пропускал через проверку гейтвея `19 J533` все блоки кроме `fpke / bcm / mrr`, из-за чего, например, радар `2Q0907572AA (ACCCONTIMQB)` ошибочно помечался как «не относится к линейке Continental 3Q0 907 530». Теперь все поддерживаемые типы блоков отображаются корректно со своими тегами (`[13 ACC ARS4-B]`, `[17 Kombi]`, `[2B ELV]`).
- **Убрано ложное сообщение о записи `EEL 0x006A` в fallback `0x9911` и добавлена расшифровка `NRC 0x7F / 0x22` при обучении на катушке LF (#390, #391).** Когда прошивка приборки отклоняет ключ в `Mode 3` (`Job 6` → `NRC 0x25`), она пропускает `Job 8` и не заполняет очередь радиоключей `EEL 0x006A`; fallback-регистрация UID в `EEL 0x0067` теперь выводит явное предупреждение (`WARN`) о том, что `EEL 0x006A` не заполнена (иммо работает, но радиоканал нужно переносить вручную или сохранять в `09 BCM`). При ответе `7F 2E 7F` / `7F 2E 22` на `2E 02E1 40 01` ContiTool опрашивает `22 02ED` и вместо сырого кода объясняет, что все `N/N` слотов уже обучены (нужно нажать «3. Завершить обучение») или приборка не находится в режиме обучения.
- **Добавлена панель `3G0920740C` (`SW 0310`) в список официально проверенных `17 Kombi` (`KOMBI_VERIFIED_PART_NUMBERS`).**
- **Повышена надёжность обучения ключей на катушке LF (`17 Kombi` / `17 FPK_E`), проверки DTC и оффлайн-работы с дампами.** В `1A (Mode 5)` на `17 Kombi` выходные буферы `Slot A/B` очищаются вместо предзаписи, добавлены readback-лог `immo_flags`/`EEL 0x0069` и чтение регистра статуса `Job 7` (`ram_slot_a_addr + 0x30`) при `NRC 0x25`, откат к исходному режиму при прерывании записи, сохранение `KESSY` при смене gateway-линка и сверка живых `CRC-32(Slot A/B)` и активного списка ключей. Устранено появление лишней плашки «Ожидает записи в ЭБУ» после обучения ключей через катушку, добавлена строгая валидация ответов DTC (`BCM` / `ELV` / `Kombi` / `FPK_E` / шина), защита от перезаписи исходных дампов при экспорте, изоляция сессий при смене блока и дополнительная очистка секретных полей JSON в отчётах о проблеме (с сохранением CAN-кадров `can.jsonl`).

### 🇬🇧 Changes since RC42

- **Fixed Adapter Dialog Link Check Recognition for `13 ACC ARS4-B` (`2Q0 907 572`), `17 Kombi`, and `2B ELV`.** `ConnectionDialog._check_ok` previously skipped the `19 J533` gateway check only for `fpke / bcm / mrr`, causing `2Q0907572AA (ACCCONTIMQB)` radars, V850E2 `17 Kombi` clusters, and `2B ELV` locks to be falsely flagged as unsupported `J533` gateways. All supported ECU kinds now report green status with their proper tags (`[13 ACC ARS4-B]`, `[17 Kombi]`, `[2B ELV]`).
- **Fixed Misleading `EEL 0x006A` Log in `0x9911` Fallback & Decoded `NRC 0x7F / 0x22` on `2E 02E1 40 01` (#390, #391).** When cluster firmware rejects a key in `Mode 3` (`Job 6` → `NRC 0x25`), it skips `Job 8` and leaves `EEL 0x006A` empty; the `0x9911` `EEL 0x0067` fallback now logs a clear warning that `EEL 0x006A` was not populated (immobilizer UID works, but `09 BCM` FFB remote adaptation from `17` will not include it). When `2E 02E1 40 01` returns `7F 2E 7F` or `7F 2E 22`, ContiTool now polls `22 02ED` and explains that all `N/N` target slots are already filled (click `3. Finish learning` or reopen with a higher `N`) or that the cluster is not in learning mode.
- **Added `3G0920740C` (`SW 0310`) to `KOMBI_VERIFIED_PART_NUMBERS`.**
- **Hardened LF Coil Key Learning (`17 Kombi` / `17 FPK_E`), DTC Confirmation, Offline File Safety & Session Isolation.** `17 Kombi` `1A (Mode 5)` now clears `Slot A/B` output RAM buffers instead of pre-populating them, logs live `immo_flags`/`EEL 0x0069` readback and the 4-byte `Job 7` status register (`ram_slot_a_addr + 0x30`) on `NRC 0x25`, rolls back to the original mode if aborted before committing `EEL 0x0068`, preserves live `KESSY` flags across gateway link recreation, and cross-checks live `CRC-32(Slot A/B)` and active key IDs on both `Kombi` and `FPK_E`. Also eliminated the misleading "Pending write to ECU" banner after coil learning, enforced strict DTC response validation across `BCM`/`ELV`/`Kombi`/`FPK_E`/Bus scan, prevented exports from overwriting source/working dumps, isolated ECU state on unit changes, and scrubbed secret JSON keys in default problem reports while keeping `can.jsonl` frame diagnostics intact.

## 2.3.0-rc42 — 2026-12-17

> [!IMPORTANT]
> **RC42** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC42** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC41

- **Исправлено обучение новых (незаписанных) ключей на всех `V850E2 17 Kombi` в режиме `1A (Mode 5)` и восстановление ранее «полузалоченных» чипов.** Устранено смещение `+1` байта флага `immo_flags` (`EEL 0x0068` `payload + 0x42` / `rec[0x44]`) и 6 таймеров блокировки (`payload + 0x43..+0x48` / `DID 0x02EF`) в `kombi_prepare_additive_coil_learning`, `_direct_sl7_exit_learning_mode`, `parse_fpke_immo_config` и `apply_kombi_dflash_edits`. Ранее бит `0` флага `immo_flags` («`S0/S1` загружены в `EEL 0x0069`») оставался `0`, из-за чего `Job 7` записывал и лочил только `K_c` (`CS`), а затем прерывал запись `Slot A / Slot B` с `NRC 0x25` (`02EE = 0xBC`). Теперь новые чистые ключи обучаются с первой попытки, а ранее недозаписанные ключи с залоченным `CS` и незалоченными `Slot A / Slot B` полностью дообучаются повторным запуском `1A` → `40 01`.
- **Сброс очереди радиоканала `Job 9` (`EEL 0x0067[0x22..0x24]` + `EEL 0x006A`) и защита старых радиоключей `09 BCM` в режиме `1A`.** При входе в дообучение `1A (Mode 5)` на `17 Kombi` и `17 FPK_E` теперь инициализируются `ffb_queue_count = 0`, `failed_ffb_slot_mask = 0`, `ch3_ffb_sync_pending = 0x80`, обнуляется буфер `EEL 0x006A` и очищается `ram_slots_flag_addr`, как в штатной прошивке (`0x00194526` / `0x0013A544`). При завершении `1A` с сохранёнными старыми ключами и включённой галкой `80 01` диалог предупреждает о перезаписи старых пультов в `09 BCM` и предлагает безопасно завершить обучение через `80 00` с последующим слиянием пультов в `09 BCM -> Адаптировать FFB по 17`.
- **Сохранение `KESSY` на `SW 2220 / 2210 / 2318`, партнёров `75 OCU / VTS` в `2E 02F7` и диагностика `RH850 FPK_E`.** Исправлено чтение битов `key_over_can` (`0x80`) и `restart_window_disabled` (`0x40`) из `EEL 0x0068[0x41]` на 6-партнёрных `Kombi` (чтобы `1B` / `ClusterLearningDialog` не терял `KESSY`), сохранение `75 OCU / VTS` в `2E 02F7` на 8-партнёрных `Kombi` (`SW 0310 / 0312 / 4191`) с авто-фоллбэком `& 0x3F` при `NRC 0x31`, а также добавлены диагностика `OwnLockedKeyMissingSyncError` и авто-выход из режима обучения для `RH850 FPK_E`.

### 🇬🇧 Changes since RC41

- **Fixed Blank-Key Learning in `1A (Mode 5)` on All `V850E2 17 Kombi` Clusters & Recovery of Previously Half-Locked Chips.** Corrected the `+1`-byte offset of `immo_flags` (`EEL 0x0068` `payload + 0x42` / `rec[0x44]`) and all 6 lockout timers (`payload + 0x43..+0x48` / `DID 0x02EF`) across `kombi_prepare_additive_coil_learning`, `_direct_sl7_exit_learning_mode`, `parse_fpke_immo_config`, and `apply_kombi_dflash_edits`. Previously, `immo_flags` bit 0 (`S0/S1` valid in `EEL 0x0069`) remained `0`, causing `Job 7` to write and lock `K_c` (`CS`) first and then abort with `NRC 0x25` (`02EE = 0xBC`) before programming `Slot A / Slot B`. Brand-new blank keys now bind cleanly on the first attempt, and keys previously interrupted after `CS` lock complete programming (`Slot A / Slot B` + `0x9911` + `EEL 0x0067 / 0x006A`) on `1A` → `40 01`.
- **Firmware-Faithful `Job 9` UHF Queue Initialization (`EEL 0x0067[0x22..0x24]` + `EEL 0x006A`) & `09 BCM` Remote Preservation Guard in `1A`.** Entering `1A (Mode 5)` on both `17 Kombi` and `17 FPK_E` now resets `ffb_queue_count = 0`, `failed_ffb_slot_mask = 0`, `ch3_ffb_sync_pending = 0x80`, zeroes `EEL 0x006A`, and clears `ram_slots_flag_addr` (matching firmware `0x00194526` / `0x0013A544`). When finishing `1A` with preserved existing keys while `80 01` is checked, `ClusterLearningDialog` now warns that direct `80 01` overwrites existing `09 BCM` remotes and offers to finish safely with `80 00` for additive merging via `09 BCM -> Adapt FFB from 17`.
- **Preserved `SW 2220 / 2210 / 2318` `KESSY` Flags, `75 OCU / VTS` Partner Bits in `2E 02F7`, and `RH850 FPK_E` Diagnostics.** Decoded `key_over_can` (`0x80`) and `restart_window_disabled` (`0x40`) from `EEL 0x0068[0x41]` on 6-partner `Kombi` layouts so `ClusterLearningDialog` preserves `KESSY` across `1B (2E 02F7)`, preserved `75 OCU / VTS` (`0x40 / 0x80`) in `2E 02F7` on 8-partner `Kombi` (`SW 0310 / 0312 / 4191`) with automatic `& 0x3F` fallback on `NRC 0x31`, and added `OwnLockedKeyMissingSyncError` probing plus post-`80 00` `still_learning` exit handling on `RH850 FPK_E`.

## 2.3.0-rc41 — 2026-12-17

> [!IMPORTANT]
> **RC41** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC41** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC40

- **Криптографическая проверка слотов `Slot A / Slot B` (`32 Б Dealer Sync`) и диагностика «полузалоченных» чипов при обучении ключей на `17 Kombi` и `17 FPK_E`.** Поскольку диагностический DID `22 02EE` (`0xBC`) проверяет только 16-байтный `CS` (`K_c`) и первый лок `0x01F`, но не читает страницы пользовательской синхры `0x070..0x07F` (`Slot A / Slot B`) и финальный лок `0x060` (`0x9911`), добавлена обязательная сверка расшифрованных в ОЗУ приборки буферов `Slot A / Slot B` по `CRC-32` против `EEL 0x0068` (и флага `ram_slots_flag_addr & 0x03 == 0x03`). Неподходящие/неотформатированные чипы (`ID48` вместо `Megamos AES MQB48`, сырые `XT27 / KD48` без профиля `MQB48`, либо дилер-ключи, залоченные только с 16 Б `CS` без 32 Б `Dealer Sync`) больше никогда не дописываются в `EEL 0x0067` (что оставляло `SAFE` на панели) и сразу диагностируются с точной причиной и инструкцией разблокировки.
- **Уточнение смещения блоков `NvM` (`nvm_block_delta`) и сохранение состояния сессии катушки LF через шлюз `19 J533`.** В процедурах подготовки дообучения `1A`, восстановления `0x9911` в `1C` (`ODIS Mode 3`) и завершения обучения на `17 Kombi` добавлено автоопределение `nvm_block_delta` перед `2E FD 3A`, а в диалоге обучения ключей (`ClusterLearningDialog`) сохраняется активный режим обучения (`1A / 1B / 1C`) и `K_c` между пошаговыми операциями при работе через шлюз (`via_gateway=True`).
- **Исправлена синхронизация рабочей копии дампа после завершения обучения ключей (`80 00 / 02 <N>`).** Добавлен пропущенный импорт `contextlib` в `FpkeScreen`, из-за которого при обновлении локальной рабочей копии дампа появлялось предупреждение `name 'contextlib' is not defined`.

### 🇬🇧 Changes since RC40

- **Cryptographic `Slot A / Slot B` (`32 B Dealer Sync`) Verification & Half-Locked Transponder Diagnostics on `17 Kombi` and `17 FPK_E`.** Because diagnostic DID `22 02EE` (`0xBC`) checks only the 16-byte `CS` (`K_c`) and `0x01F` secret-key lock without validating user-sync pages `0x070..0x07F` (`Slot A / Slot B`) or final lock word `0x060` (`0x9911`), ContiTool now verifies the cluster's decrypted `Slot A / Slot B` RAM buffers against `EEL 0x0068` `CRC-32` (and `ram_slots_flag_addr & 0x03 == 0x03`). Wrong/unformatted chips (plain `ID48` instead of `Megamos AES MQB48`, raw `XT27 / KD48` not generated as `MQB48`, or dealer keys pre-locked with 16 B `CS` only without 32 B `Dealer Sync`) are blocked from entering `EEL 0x0067` (preventing `SAFE` on `KL.15`) and immediately report a dedicated diagnostic message with unlock/re-format guidance.
- **`17 Kombi` `nvm_block_delta` Auto-Discovery & Gateway LF-Coil Session State Persistence.** Added automatic `nvm_block_delta` discovery prior to `2E FD 3A` NvM reloads in `1A` additive preparation, `1C` (`ODIS Mode 3`) `0x9911` recovery, and learning-exit routines, and persisted the active coil learning mode (`1A / 1B / 1C`) and `K_c` across `via_gateway=True` (`keep_open=False`) steps in `ClusterLearningDialog`.
- **Fixed Post-Learning Working Dump Sync Warning.** Added missing `import contextlib` in `FpkeScreen`, fixing the `name 'contextlib' is not defined` warning after completing LF coil key learning (`80 00 / 02 <N>`).

## 2.3.0-rc40 — 2026-12-17

> [!IMPORTANT]
> **RC40** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC40** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC39

- **Надёжный перехват `K_5` из ОЗУ на `2B ELV` `ST SPC560D` (`3Q0905861B / 3Q0905861C / 2Q0905861x`, `SW 0020 / 0021 / 0040`) в Windows (`SLCAN / USB-CDC`).** Устранено ложное досрочное закрытие окна опроса по хвосту `0xFFFFFFFF` на `Block 2` (`24 Б`, загружается непосредственно перед `Block 3`) и предребутных ответах до срабатывания `SWT` (`~7.8 мс`). Снят лимит `24` проб, окно чтения расширено до `350 мс` с ранним выходом строго по блокам после `Block 3` (`Blocks 7..33`), а приём ответов `42B` переведён на полностью неблокирующий `recv(timeout=0.0)` с `perf_counter`-пейсингом `0.86..1.02 мс`, чтобы `pyserial` в Windows не «просыпал» `1.0 мс` тик открытого текста `Block 3`.
- **Полная поддержка `2B ELV` `3Q0 905 861` (`HW H05`, `SW 0031`, `Renesas V850 D70F3624`) с индивидуальным `seed10`.** Снято ограничение `sw_version == "0032"` на восстановление `K_5` из ОЗУ, добавлен автоматический поиск буфера `EEH Copy 0` в `.sbss` по покоящемуся `Block 33` (`0x0789` + `CRC-32`) на произвольном байтовом смещении, адаптированы тайминги окна `UDS 11 02` под высоколатентные `D-PDU / J2534` адаптеры (`Scanmatik / VAS 6154`), а также исправлено чтение `sw_version` из `Block 1` (`0x0139[46:50]`) в офлайн-парсере.
- **Устранён обрыв чтения 32 КБ / 64 КБ `Data Flash` `2B ELV` на медленных `D-PDU` адаптерах (`VNCI 6154A`).** При чтении `42B` кадры пробуждения `NMH` (`0x1B000010`) теперь отправляются каждые `2.0 с` по таймеру (помимо шага `512` чанков), не давая защёлке усыпить CAN-трансивер через `5.88 с` на стенде, а при одиночном таймауте выполняется автоматическое пробуждение `send_elv_wake_burst` перед повторным чтением.

### 🇬🇧 Changes since RC39

- **Reliable `1.0 ms`-Tick `K_5` RAM Recovery on `ST SPC560D` `2B ELV` (`3Q0905861B / 3Q0905861C / 2Q0905861x`, `SW 0020 / 0021 / 0040`) on Windows `SLCAN / USB-CDC`.** Removed the `0xFFFFFFFF`-tail early-exit heuristic that prematurely aborted polling on `Block 2` (`24 B`, loaded right before `Block 3`) and pre-`SWT` reset replies. Removed the `24`-probe cap, extended the boot window to `350 ms` with verified post-`Block 3` early exit (`Blocks 7..33`), and switched RX polling inside the window to non-blocking `recv(timeout=0.0)` with `0.86..1.02 ms` `perf_counter` pacing so Windows `pyserial` never oversleeps the `1.0 ms` `State 4` plaintext window.
- **Full `2B ELV` `3Q0 905 861` (`HW H05`, `SW 0031`, `Renesas V850 D70F3624`) Custom-`seed10` Support.** Enabled live `EEH` RAM `K_5` recovery beyond `SW 0032`, added byte-aligned `.sbss` auto-discovery of `EEH Copy 0` via resting `Block 33` (`0x0789` + `CRC-32`), tuned `UDS 11 02` boot-window timings for higher-latency `D-PDU / J2534` interfaces (`Scanmatik / VAS 6154`), and fixed offline `Block 1` (`0x0139[46:50]`) `sw_version` extraction.
- **Fixed `2B ELV` 32 KiB / 64 KiB `Data Flash` Read Timeouts on Slow `D-PDU` Adapters (`VNCI 6154A`).** Added time-based `2.0 s` `NMH` (`0x1B000010`) keepalive frames alongside the 512-chunk interval so isolated bench ELVs never enter `NMH` transceiver sleep at `5.88 s`, plus automatic `send_elv_wake_burst` wake-on-retry in `_read_backup_chunk`.

## 2.3.0-rc39 — 2026-12-17

> [!IMPORTANT]
> **RC39** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC39** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC38

- **Штатное переобучение уже привязанных ключей по протоколу `ODIS WFS5 Mode 3` (`1C`) и синхронизация радиоканала с `09 BCM` (`80 02`, [#378](https://github.com/perkthefox/mqb_contitool/issues/378)).** Добавлен режим `1C. Переобучить родные ключи (ODIS Mode 3)` (`2E 02E1 <MAC> 01 <N>` -> пошаговый опрос `40 01` -> `02 <N>` + `80 02`) для `17 FPK_E` и `17 Kombi VDD` без требования предварительного извлечения `S0 / S1` и без перезаписи заблокированных страниц `Slot A/B` (`0xBB11`). Приборка считывает по 125 кГц LF-катушке актуальный 32-битный `UHF Serial ID` и живой 24-битный `Rolling Counter` каждого брелока в очередь `EEL 0x006A` и передаёт их в `09 BCM`, а ранее обученные неоригинальные чипы `0x9911` автоматически восстанавливаются в `EEL 0x0067`.
- **Поддержка виртуальных приборок 1-го поколения `12.3" AID12 / FPKS` (`V850E2`, `EV_DashBoardVDDMQBAB`) через `SL 7` и надёжная перезагрузка `17 Kombi`.** Панели `5G1 / 5GG / 3G0 / 5NA / 3V0 920 790..D / 791x / 794x / 795x / 798x / 890..D / 891x / 895x` с `EV_DashBoardVDDMQBAB` теперь автоматически маршрутизируются в `17 Kombi (SL 7)` вместо `17 FPK_E (SL 8)`. Добавлена верифицированная процедура `ECUReset` (`UDS 11 02 -> 11 01` с переключением сессии при `NRC 0x7E` и профильным `SecurityAccess` для `SW 2220`) после записи `DataFlash` и очистки ошибок.
- **Ремонт нестираемых ошибок `B2000` и авто-патч самопроверки динамика (`B200041`) на `17 Kombi` и `17 FPK_E`, плюс обход `14 EF` (`SW 0620 / 4192 / 4193`).** Добавлены живой сброс событий `B2000` по CAN через поставщицкий сервис `2E FD FF 02 <event_id> 00`, офлайн-ремонт слотов `EEL 0x0047..0x005E` / счётчиков `0x0046` / `0x0060` в `DataFlash` и автоматический поиск/отключение самопроверки внутреннего динамика в `CodeFlash` с пересчётом `.MemCheckCrcTblApp` CRC-32. Улучшен тайминг потока `SL 8` для `SLCAN / CAN Hacker` и автоперебор `4192 <-> 4193` при отклонении `14 EF`.
- **Полный бэкап/восстановление `NvM` + `XCP SRAM`, ремонт `B2000` и криптографическая персонализация Virgin `09 BCM` ([#379](https://github.com/perkthefox/mqb_contitool/issues/379), [#380](https://github.com/perkthefox/mqb_contitool/issues/380), [#382](https://github.com/perkthefox/mqb_contitool/issues/382)).** Добавлены чтение всех логических блоков `NvM` (`23 12` в `10 4F`) и открытого окна `XCP SRAM`, запись датасетов / восстановление `NvM` и пересчёт контрольных сумм `FEE` через `3D 12` со сбросом `B2000xx` в `10 4F`. Подтверждён и добавлен заводской Continental Virgin `IKA` (`439312a4ef501d705328a64c28c72372`) для двухшаговой персонализации новых/чистых `09 BCM` (`2E 00BE -> 2E 00BD`), добавлен профиль `5Q0937085CC` (`dg_0312`) и пробуждение маршрутизации шлюза `19 J533`.
- **Ранний перехват `K_5` в окне загрузки `12..22 мс` на защёлках `2B ELV` `ST SPC560D` (`2Q0 / 3Q0905861B/C`, `SW 0020 / 0021 / 0040`).** Реализовано высокоточное двухчанковое потоковое чтение `42B` из `Copy 0` (`0x400019F1`) с офлайн-проверкой кандидатов по незашифрованному CRC-32 трейлеру `Block 3` и онлайн-подтверждением `22 02E0 -> 22 02F9` на защёлках с индивидуальным `Shadow Flash`.
- **Поддержка радаров `13 ACC` (`MRR` `SW X720 / 0402` и `ARS4B` `2Q0907572x`) и защита от отвала USB-COM ([#366](https://github.com/perkthefox/mqb_contitool/issues/366), [#369](https://github.com/perkthefox/mqb_contitool/issues/369), [#373](https://github.com/perkthefox/mqb_contitool/issues/373), [#381](https://github.com/perkthefox/mqb_contitool/issues/381), [#383](https://github.com/perkthefox/mqb_contitool/issues/383)).** Добавлены поддержка инженерных прошивок Bosch MRR `SW X720` и Gen1 `SW 0402` (без `DID 0x0902`), расшифровка ключей `IKA / GFA / KS_META` напрямую из `CFlash + FEE` через `VFBL` на `2Q0907572x` (`ARS4B`), автопроверка Virgin `DID 0x0440` через шлюз и автоматическое переоткрытие `FpkeCanLink` при отвале USB-сериал порта (`ClearCommError`) в Windows.

### 🇬🇧 Changes since RC38

- **Native `ODIS WFS5 Mode 3` (`1C`) Re-Learning for Existing Locked Keys & `09 BCM` Remote Sync (`80 02`, [#378](https://github.com/perkthefox/mqb_contitool/issues/378)).** Added `1C. Re-learn existing keys (ODIS Mode 3)` (`2E 02E1 <MAC> 01 <N>` -> stepped `40 01` coil trigger -> `02 <N>` + `80 02`) for `17 FPK_E` and `17 Kombi VDD` without needing `S0 / S1` beforehand and without touching hardware-locked `Slot A/B` pages (`0xBB11`). Each keyfob's real 32-bit `UHF Serial ID` and live 24-bit `Rolling Counter` are captured over the 125 kHz LF coil into `EEL 0x006A` and handed off to `09 BCM`, with automatic `EEL 0x0067` recovery for own-locked `0x9911` aftermarket transponders.
- **Gen1 `12.3" AID12 / FPKS` (`V850E2`, `EV_DashBoardVDDMQBAB`) `SL 7` Support & Verified `17 Kombi` `ECUReset`.** `5G1 / 5GG / 3G0 / 5NA / 3V0 920 790..D / 791x / 794x / 795x / 798x / 890..D / 891x / 895x` clusters reporting `EV_DashBoardVDDMQBAB` now automatically route to `17 Kombi (SL 7)` instead of `17 FPK_E (SL 8)`. Added verified `ECUReset` (`UDS 11 02 -> 11 01` with `NRC 0x7E` session fallback and profile-aware `SW 2220` `SecurityAccess`) after `DataFlash` writes and fault clearing.
- **Cluster `B2000` CAN & Offline Repair, Auto-Discovered Speaker Self-Test Patch (`B200041`), and `14 EF` Stream Hardening.** Added live CAN `B2000` erasure (`2E FD FF 02 <event_id> 00`), offline `EEL 0x0047..0x005E` / `0x0046` / `0x0060` `DataFlash` repair, and automatic internal speaker self-test patching in `CodeFlash` with `.MemCheckCrcTblApp` CRC-32 recalculation for both `17 Kombi` and `17 FPK_E`, plus relaxed `SLCAN / CAN Hacker` `SL 8` pacing and `4192 <-> 4193` retry on `14 EF`.
- **`09 BCM` Full Logical `NvM` + `XCP SRAM` Backup/Restore, `B2000` Checksum Repair, and Virgin `IKA` Personalization ([#379](https://github.com/perkthefox/mqb_contitool/issues/379), [#380](https://github.com/perkthefox/mqb_contitool/issues/380), [#382](https://github.com/perkthefox/mqb_contitool/issues/382)).** Added full logical `NvM` backup (`23 12` in `10 4F`) + `XCP SRAM` snapshot, dataset/backup restore and `FEE` CRC recalculation via `3D 12` with `10 4F` `B2000xx` clearing, verified Continental Virgin `IKA` (`439312a4ef501d705328a64c28c72372`) two-step personalization (`2E 00BE -> 2E 00BD`), `5Q0937085CC` (`dg_0312`) support, and `19 J533` gateway wake/keepalive.
- **Early-Boot `12..22 ms` `K_5` RAM Recovery on `ST SPC560D` `2B ELV` (`2Q0 / 3Q0905861B/C`, `SW 0020 / 0021 / 0040`).** Added high-precision two-chunk `42B` streaming capture from `Copy 0` (`0x400019F1`) with offline `Block 3` CRC-32 trailer filtering and `22 02E0 -> 22 02F9` verification on units with per-device `Shadow Flash`.
- **`13 ACC` Radar Fixes (`MRR` `SW X720 / 0402`, `ARS4B` `2Q0907572x`) & Windows `ClearCommError` Handle Recovery ([#366](https://github.com/perkthefox/mqb_contitool/issues/366), [#369](https://github.com/perkthefox/mqb_contitool/issues/369), [#373](https://github.com/perkthefox/mqb_contitool/issues/373), [#381](https://github.com/perkthefox/mqb_contitool/issues/381), [#383](https://github.com/perkthefox/mqb_contitool/issues/383)).** Added Bosch MRR engineering `SW X720` and Gen1 `SW 0402` (`DID 0x0902`-less) support, `VFBL` `CFlash + FEE` `IKA / GFA / KS_META` decryption on `2Q0907572x` (`ARS4B`), gateway Virgin `DID 0x0440` detection, and automatic eviction of dropped Windows `pyserial` handles (`ClearCommError`).

## 2.3.0-rc38 — 2026-12-16

> [!IMPORTANT]
> **RC38** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC38** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC37

- **Устранён нативный вылет `ContiTool.exe` в Windows и обрыв чтения приборок `17 Kombi` / `17 FPK_E` по `SLCAN` и `J2534`.** Исправлена потоковая гонка между `OperationWorker` и фоновым потоком `fpke-keepalive` при одновременном обращении к `serial.serialwin32.Serial.read()` (`OVERLAPPED`) в `_tune_slcan_bus`, которая вызывала нативный краш процесса в Windows либо потерю входящих `ConsecutiveFrame` (`CF 29 / 2a`). Добавлена потоковая сериализация `RLock` для вендорских `J2534` DLL, запрос `STmin = 1 мс` для длинных ответов по `slcan`, дочитывание хвоста ISO-TP пачки до тишины перед повтором (чтобы полудуплексный `AUTOSAR Dcm` освобождал буфер) и автоматический повтор чтения чанков `UDS 0x23`.
- **Поддержка 16 КиБ / 272 КиБ дампов `Shadow Flash` (`0x00200000..0x00203FFF`) и улучшенная диагностика `2B ELV` `3Q0905861B/C` и `2Q0905861x` (`ST SPC560D`).** Расшифровка `seed10` теперь напрямую принимает стандартные 16 КиБ дампы `SFLASH` (`0x00200000..0x00203FFF`) и совмещённые 272 КиБ дампы (`256 КиБ CFLASH + 16 КиБ SFLASH`) от программаторов (`VVDI Prog`, `Multiprog`, `Orange5`, `Xprog`), включая авто-подхват соседнего файла в папке; исправлено офлайн-определение `file_identity` для `3Q0905861B / 3Q0905861C` и обновлены подсказки GUI/CAN для блоков `SPC560D` с индивидуальным `Shadow Flash`.
- **Исправлена привязка радиоключей `FFB` в `09 BCM` напрямую из приборок `17 Kombi VDD` по CAN ([#374](https://github.com/perkthefox/mqb_contitool/issues/374)).** Устранены ошибка `can_kombi_full_read() got an unexpected keyword argument 'include_cflash'`, передача `session_dir` / `out_root` и извлечение пути `report['dflash']['output']` при чтении живой приборки `EV_DashBoardVDDMQBAB` (`3G0 / 5NA / 5F0 / 8V0`) из экрана `09 BCM`.

### 🇬🇧 Changes since RC37

- **Fixed Windows Native Crash & `17 Kombi` / `17 FPK_E` `UDS 0x23` Read Aborts on `SLCAN` and `J2534`.** Eliminated a concurrent `serial.serialwin32.Serial.read()` (`OVERLAPPED`) race between `OperationWorker` and the `fpke-keepalive` thread in `_tune_slcan_bus` that caused native Windows crashes or dropped `ConsecutiveFrame` (`CF 29 / 2a`) packets. Added `RLock` serialization around Windows vendor `J2534` DLL calls, `STmin = 1 ms` flow control for multi-frame `slcan` bursts, `drain_until_quiet()` before retrying mid-burst ISO-TP errors on half-duplex `AUTOSAR Dcm`, and resilient chunk retries in `fpke_read_memory_0x23`.
- **16 KiB / 272 KiB `SPC560D Shadow Flash` (`0x00200000..0x00203FFF`) Support & `3Q0905861B/C` Diagnostics for `2B ELV`.** `seed10` extraction and sibling auto-discovery now accept full 16 KiB `SPC560D` `SFLASH` programmer dumps (`0x00200000..0x00203FFF`) and 272 KiB combined `CFLASH + SFLASH` dumps alongside 1 KiB slices; fixed offline `_spc_file_identity` detection for `3Q0905861B / 3Q0905861C` and added `SPC560D`-specific `Shadow Flash` guidance in GUI and CAN workflows.
- **Fixed Live `17 Kombi VDD` -> `09 BCM` `FFB` Remote Adaptation Over CAN ([#374](https://github.com/perkthefox/mqb_contitool/issues/374)).** Fixed `can_kombi_full_read() got an unexpected keyword argument 'include_cflash'`, `session_dir` / `out_root` forwarding, and `report['dflash']['output']` extraction when reading a live `EV_DashBoardVDDMQBAB` cluster (`3G0 / 5NA / 5F0 / 8V0`) from `09 BCM`.

## 2.3.0-rc37 — 2026-12-16

> [!IMPORTANT]
> **RC37** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC37** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC36

- **Сброс нестираемой защёлки `B200000` / `B11F7xx` по CAN / OBD-II на `2B ELV` `2Q0 / 3Q0B-C` (`ST SPC560D`, `EV_ELVMarqMQBA0`).** В GUI (**Ошибки (DTC)** -> **Сброс B2000 (10 4F)**) и CLI (`elv reset-b2000 -y`) добавлен штатный сервисный сброс Marquardt (`UDS 10 4F -> 14 FF FF FF` -> ожидание записи `C90FL_EEE` -> `UDS 11 02 KeyOffOnReset`), работающий как напрямую по Komfort CAN, так и в автомобиле через шлюз `19 J533`. Сброс обнуляет все 25 аварийных счётчиков ASIL-D в `Block 33` (`dataID = 46`), стирает перманентные ошибки с флагом `0x08` и снимает защёлку Stage 3/5 в ОЗУ, не затрагивая `Immo K_5`, `VIN`, `FAZIT`, привязку к приборке (`IDp/IDac`), кодировку (`0x0600`) и статус ригеля (`Block 31`).
- **Декодирование `Block 33` и офлайн-ремонт 64 КиБ `DataFlash` (`SPC560D`).** Анализ и экран `2B ELV` теперь расшифровывают `Block 33` (номера насыщенных мониторов `0xFF`, проверка комплементов `0x0C / 0xF3`, адрес последнего вызова `LR`, индикатор `B2000` в навигации), а кнопка **Сохранить дамп со сброшенным B2000 (.bin)…** и команда `elv repair-b2000-dflash` пересобирают чистые `Block 33`, `Blocks 9..29` и `Block 32` в 64 КиБ дампе офлайн с сохранением всех ключей и синхронизации.
- **Исправление адаптеров `gs_usb` (CANable candleLight) и перевода радара `13 ACC` из Bosch `STIL 5.6` в `VAG FBLv`.** Исправлена ошибка `TypeError: '<=' not supported between instances of 'int' and 'str'` в `python-can` `GsUsbBus` при передаче строкового канала (`"0"`, `""`, `"can0"`, `"bus:addr"`), а также добавлено автообнаружение USB-адаптеров `gs_usb` в диалоге подключения и `can ports` с корректным освобождением WinUSB-дескрипторов в Windows.

### 🇬🇧 Changes since RC36

- **Live CAN / OBD-II `B200000` / `B11F7xx` ASIL-D Latch Reset for `2Q0 / 3Q0B-C` `2B ELV` (`ST SPC560D`, `EV_ELVMarqMQBA0`).** Added Marquardt's EOL safety-latch reset (`UDS 10 4F -> 14 FF FF FF` -> `C90FL_EEE` NvM commit hold -> `UDS 11 02 KeyOffOnReset`) in GUI (**Faults (DTC)** -> **Reset B2000 (10 4F)**) and CLI (`elv reset-b2000 -y`), working both on direct Komfort CAN and in-vehicle through `19 J533`. Zeroes all 25 ASIL-D counters in `Block 33` (`dataID = 46`), clears permanent `0x08`-flagged DTCs, and reboots `SPC560D` + `RL78` without touching `Immo K_5`, `VIN`, `FAZIT`, cluster binding (`IDp/IDac`), coding (`0x0600`), or bolt position (`Block 31`).
- **Offline `Block 33` Decoding & 64 KiB `SPC560D` `DataFlash` `B2000` Repair.** `2B ELV` analysis and GUI now decode `Block 33` (saturated `0xFF` monitor IDs, `0x0C / 0xF3` complement integrity, saved caller `LR`, and a `B2000` nav badge), while **Save B2000-repaired dump (.bin)…** and `elv repair-b2000-dflash` rebuild clean `Block 33`, `Blocks 9..29`, and `Block 32` records offline while preserving all immobilizer keys and synchronization data.
- **`gs_usb` (CANable candleLight) Channel Normalization & `13 ACC` Bosch `STIL 5.6` -> `VAG FBLv` Fix.** Fixed `TypeError: '<=' not supported between instances of 'int' and 'str'` in `python-can` `GsUsbBus` when opening string channel specifiers (`"0"`, `""`, `"can0"`, `"bus:addr"`), and added automatic `gs_usb` USB adapter discovery in the connection dialog and `can ports` with proper Windows WinUSB handle disposal.

## 2.3.0-rc36 — 2026-12-16

> [!IMPORTANT]
> **RC36** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC36** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC35

- **Защита от сбоя на `40%` и затирания DataFlash при записи `17 Kombi VDD` на автомобиле.** Перед вызовом `2E FD E3` на всех адаптерах (`slcan`, `canhacker`, `j2534`, `dpdu`) добавлена проверка предусловий `UDS 0x2E` (`RPM = 0`, `0 км/ч`) и безопасная zero-wear проверка активности драйвера `EEL` (`KL15 = ON`) на `EEL 0x0001`: при выключенном зажигании (`7F 3D 10`), просадке питания (`7F 3D 72`) или заведённом двигателе (`7F 2E 22`) операция останавливается **до** очистки `EEL 0x0063..0x006B`. Для аппаратного ISO-TP (`D-PDU` / `J2534`) удерживается единая `uds_session()` с окном ожидания `35 с` на компакцию секторов (`0x78`) и прозрачным автовосстановлением сессии / `SL 7`.
- **Запись и восстановление бэкапов DataFlash `17 FPK_E` через `VNCI / VAS 6154 (D-PDU)` в автомобиле.** Снята блокировка на запись `Dflash.bin` по `D-PDU` для открытых с диска бэкапов: при запуске записи или чтения автоматически проверяется наличие шлюза `19 J533` (`0x710/0x77A`) и поднимается `J533` RAM-bridge для потоковой работы на уровне 8.
- **Аварийное восстановление радаров `13 ACC` Bosch MRR (`3Q0 / 3QF / 5Q0 / 5QF`) через `STIL 5.6` и прошивка `.frf` / `.odx` (#372).** Добавлен перехват холодного старта Bosch `STIL 5.6` (`0x7A2/0x7A3`) с переходом в штатный `VAG FBLv` (`0x757/0x7C1`), а также распаковка и прошивка заводских контейнеров `.frf` / `.odx` по UDS (`34 / 36 / 37`) с проверкой подписи (`31 01 02 02` / `FF 01`).
- **Исправление чтения `IKA` на Gen1 и поддержка Virgin `09 BCM` (`7F 80 01 35`).** Исправлены смещения рабочего буфера персонализированного `IKA` на прошивках Gen1 (`0112`, `0137`, `0175`), добавлено ожидание перезагрузки NvM после `11 01` HardReset и корректная обработка новых/чистых блоков Virgin `09 BCM` (`GFA = 00*16`, `7F 80 01 35`) без ложного таймаута `Crypto Job 3`.
- **Повышенная надёжность CAN / SLCAN / CAN Hacker и чтения `2B ELV`.** Добавлены очистка приёмных буферов и ресинхронизация адаптера при потере кадров, адаптивные таймауты и точечный повтор чтения пропущенных чанков 64 КБ DataFlash на `2B ELV` (`SPC560D` / `78K0R`).

### 🇬🇧 Changes since RC35

- **In-Vehicle `17 Kombi VDD` `40%` DataFlash Wipe Prevention & `D-PDU` / `J2534` Resilience.** Added pre-`2E FD E3` `UDS 0x2E` standstill checks (`RPM = 0`, `0 km/h`) and a non-destructive zero-wear `EEL` readiness check (`KL15 = ON`) on `EEL 0x0001` across all adapters (`slcan`, `canhacker`, `j2534`, `dpdu`), aborting **before** `EEL 0x0063..0x006B` is touched if ignition is OFF (`7F 3D 10`), battery voltage is out of range (`7F 3D 72`), or the engine is running (`7F 2E 22`). Gateway sessions now keep hardware `uds_session()` open with a `35 s` `0x78` sector-compaction window and automatic `10 60` / `SL 7` recovery.
- **In-Vehicle `17 FPK_E` DataFlash Backup Restore Over `VNCI / VAS 6154 (D-PDU)`.** Enabled writing offline `Dflash.bin` backups over `D-PDU` with automatic `19 J533` gateway discovery (`0x710/0x77A`) and `J533` RAM-bridge activation for Level-8 block streaming.
- **Bosch `STIL 5.6` Cold-Boot Unbrick & `.frf` / `.odx` Flashing for `13 ACC` MRR Radars (`3Q0 / 3QF / 5Q0 / 5QF`, #372).** Added cold-boot `STIL 5.6` (`0x7A2/0x7A3`) handover into `VAG FBLv` (`0x757/0x7C1`) plus `.frf` / `.odx` extraction and UDS `34 / 36 / 37` flashing with `31 01 02 02` / `FF 01` verification.
- **Gen1 `09 BCM` Personalized `IKA` Offset Fix & Virgin BCM (`7F 80 01 35`) Support.** Fixed `ika_working_addr` offsets on Gen1 firmwares (`0112`, `0137`, `0175`), added post-`11 01` NvM reload stabilization, and handled Virgin `09 BCM` units (`GFA = 00*16`, `7F 80 01 35`) cleanly without `Crypto Job 3` timeout errors.
- **Hardened CAN / SLCAN / CAN Hacker Transport & `2B ELV` 64 KiB Read Recovery.** Added adapter buffer flush/resync, adaptive response timeouts, and targeted per-chunk retries during `2B ELV` (`SPC560D` / `78K0R`) DataFlash reads.

## 2.3.0-rc35 — 2026-12-16

> [!IMPORTANT]
> **RC35** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC35** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC34

- **Приоритет живых буферов `Slot A / Slot B` из ОЗУ над `EEL 0x0069` при чтении `S0 / S1` (`17 Kombi VDD` и `17 FPK_E`).** Извлечение `S0 / S1` с приложенным к штатной катушке LF рабочим ключом теперь всегда сначала проверяет расшифрованные из транспондера буферы `Slot A / Slot B` (`Slot RAM`), включая принудительный перезапрос катушки и временное включение локальной катушки на блоках с KESSY, и только при отсутствии рабочего ключа в катушке использует копию `NvM 0x4E / EEL 0x0069`. Это исключает подстановку устаревшего синтетического `S0 / S1` (рассчитанного по `CRC-32`), из-за которого команда `2E 02E1 40 00` после `2E 02F7` отклоняла родные залоченные ключи с `NRC 0x25`.
- **Точное распознавание родных залоченных ключей (`22 02EE = 0xBC`) и диагностика `7F 2E 25`.** Опрос катушки LF (`02E4 / 02EE`) и обработчик `NRC 0x25` при обучении ключей теперь отличают родной залоченный ключ этой приборки, удалённый из списка `EEL 0x0067` (`var_ok = 1, locked = 1, known = 0`, байт `0xBC`), от б/у ключа чужого автомобиля (`0x3C`), выводят точную причину отказа `2E 02E1` (побайтовое несовпадение `Sync0 / Sync1` с синтетическим `S0 / S1`) и пошаговую подсказку по возврату родных ключей; в диалог подтверждения `1B (2E 02F7)` добавлено предупреждение во всех локалях (`ru`, `en`, `tr`, `zh`).

### 🇬🇧 Changes since RC34

- **Live `Slot A / Slot B` RAM Priority Over Stale `EEL 0x0069` During `S0 / S1` Extraction (`17 Kombi VDD` & `17 FPK_E`).** Extracting `S0 / S1` from a working key on the stock LF coil now always probes live transponder-decrypted `Slot A / Slot B` (`Slot RAM`) buffers first — including fresh LF coil polling and temporary KESSY local-coil activation — before falling back to `NvM 0x4E / EEL 0x0069`. This prevents a leftover `CRC-32`-synthesized `S0 / S1` stored in `EEL 0x0069` from masking the key's true factory `S0 / S1` and causing `2E 02E1 40 00` (`NRC 0x25`) rejections on locked original keys after `2E 02F7`.
- **Accurate Native-Locked Key Classification (`22 02EE = 0xBC`) & `7F 2E 25` Guidance.** LF coil polling (`02E4 / 02EE`) and `NRC 0x25` diagnostics now distinguish the cluster's own locked key removed from `EEL 0x0067` (`var_ok = 1, locked = 1, known = 0`, status `0xBC`) from a foreign vehicle's locked transponder (`0x3C`), explain byte-for-byte `Sync0 / Sync1` mismatches under synthetic `S0 / S1`, and provide clear recovery instructions; added an explicit warning to the `1B (2E 02F7)` confirmation dialog across all locales (`en`, `ru`, `tr`, `zh`).

## 2.3.0-rc34 — 2026-12-16

> [!IMPORTANT]
> **RC34** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC34** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC33

- **Расшифровка ключей и NvM для `2B ELV` `2Q0` / `3Q0B/C` на `ST SPC560D` (`EV_ELVMarqMQBA0`).** Реализован разбор двухблочного кольцевого контейнера `C90FL_EEE` с записями переменной длины и криптографии Marquardt EEH (34 логических блока, `data_id = 1..46`, `seed10` из `Shadow Flash 0x00200000`, расшифровка `AES-128-ECB` при `(flags & 0x06) == 0x02` и `CRC-32`). Теперь как при чтении 64 КиБ `DataFlash` по CAN (`read-dflash-spc`), так и при открытии дампа офлайн отображаются `K_5 / Slot A`, `IDp`, `IDac`, `VIN`, `PowerClass`, `Mode`, `FAZIT`, серийный номер, версия ПО, кодировка и сохранённые ошибки (`ELV_SPC_DTC_ORDER`).
- **Офлайн-пересборка 64 КиБ `DataFlash` (`SPC560D`).** Команды обнуления (`virginize-dflash`) и привязки (`adapt-dflash`) в GUI и CLI теперь пересобирают 64 КиБ образы `C90FL_EEE` с дозаписью в активный блок, ротацией двухблочного кольца `FSL_CopyData` и пересчётом `AES-128` + `CRC-32`; дампы 64 КиБ также поддерживаются в калькуляторе синхронизации приборки `WFS5`.
- **Онлайн-запись и автоизвлечение `K_5` из ОЗУ на `2B ELV` `SPC560D`.** Операции записи по CAN (`2E 02E2` привязка и сброс в `Virgin`, `2E 02E1` сброс `IDac`, чтение `IDp`, проверка загрузчика `10 02` + `27 11/12`) автоматически создают резервную копию 64 КиБ `DataFlash` (`0x00800000`) и подставляют текущий `K_5` без ручного ввода `--current-k5`. Если у блока индивидуальный `Shadow Flash seed10`, `K_5` автоматически извлекается из незаблокированного буфера `EEH` в ОЗУ (`0x40001A59` пассивно или в окне загрузки после `UDS 11 02`) с проверкой по `22 02F9`.
- **Запись кодировки `2B ELV` (`UDS 2E 0600`) и подбор `ELV CS` (`22 02F9`).** В GUI и CLI (`elv write-coding`) добавлена запись 8-байтной кодировки (`10 03 -> 2E F198 -> 2E 0600 -> 22 0600`), а подбор `ELV CS` по `22 02F9` (`recover-cs`) разблокирован для защёлок `SPC560D`.

### 🇬🇧 Changes since RC33

- **Key & NvM Decryption for `ST SPC560D` `2Q0` / `3Q0B/C` `2B ELV` (`EV_ELVMarqMQBA0`).** Implemented variable-length `C90FL_EEE` 2-block ring parsing and Marquardt EEH NvM decryption (34 logical blocks, `data_id = 1..46`, `Shadow Flash 0x00200000` `seed10`, `(flags & 0x06) == 0x02` `AES-128-ECB`, and `CRC-32`). Both live 64 KiB CAN reads (`read-dflash-spc`) and offline dumps now display `K_5 / Slot A`, `IDp`, `IDac`, `VIN`, `PowerClass`, `Mode`, `FAZIT`, serial number, SW version, coding, and stored trouble codes (`ELV_SPC_DTC_ORDER`).
- **Offline 64 KiB `SPC560D` `DataFlash` Rebuilding.** Offline virginization (`virginize-dflash`) and vehicle adaptation (`adapt-dflash`) in GUI and CLI now rebuild 64 KiB `C90FL_EEE` images with active-block appends, 2-block `FSL_CopyData` ring rotation, and full `AES-128` + `CRC-32` signing; 64 KiB `SPC560D` dumps are also supported in the `WFS5` Cluster Sync Calculator.
- **Automatic `K_5` Resolution & Live RAM Recovery for `SPC560D` CAN Writes.** CAN write workflows (`2E 02E2` adapt & virginize, `2E 02E1` `IDac` reset, `IDp` readout, and `10 02` + `27 11/12` bootloader check) now automatically back up 64 KiB `DataFlash` (`0x00800000`) and resolve `current_k5` without manual `--current-k5` entry. On units with an individualized `Shadow Flash seed10`, ContiTool automatically recovers `K_5` from the unblocked `EEH` SRAM staging buffer (`0x40001A59`, passively or in the post-`UDS 11 02` boot window) and verifies it live via `22 02F9`.
- **`2B ELV` Coding Write (`UDS 2E 0600`) & `22 02F9` `ELV CS` Recovery.** Added 8-byte coding write support (`10 03 -> 2E F198 -> 2E 0600 -> 22 0600`) in GUI and CLI (`elv write-coding`), and enabled `22 02F9` `ELV CS` recovery (`recover-cs`) on `SPC560D` units.

## 2.3.0-rc33 — 2026-12-16

### 🇷🇺 Что изменилось после RC32

- **CAN Hacker / CarBUS.** Ускорили разбор пакетов, поступающих частями через USB. Программа отбрасывает эхо передачи и кадры другого канала. При неполной отправке, ошибке чтения порта или переполнении очереди она останавливает обмен и сообщает причину.
- **D-PDU и J2534.** Исправили обработку отмены операций, ошибок последней отправки и повторного открытия канала. Пустое чтение J2534 больше не возвращает предыдущий кадр. Если запрос мог дойти до блока или уже начался ответ, программа не дублирует запрос при переключении транспорта.
- **ISO-TP, SLCAN и gs_usb.** Исправили проверку длины кадров и подсчёт кадров при смене размера блока, в том числе для панели приборов FPK_E. Посторонний трафик не продлевает ожидание ответа. Ускорили обработку больших буферов SLCAN и исправили освобождение устройства gs_usb при отключении.
- **Резервные копии ARS4B и ELV.** Чтение выполняется за один проход. При задержке USB программа дольше ждёт ответ ELV без повторной отправки запроса. Для ARS4B позиция возобновления обновляется только после получения полной порции данных. При потере синхронизации чтение останавливается.
- **Файлы ELV 2Q0.** Программа распознаёт сохранённые образы DataFlash объёмом 64 КиБ по повторяющимся идентификаторам внутри файла, даже после переименования. Изменение относится только к работе с файлами.
- **Отчёты об ошибках.** В журнале сохраняются доступные счётчики CAN, последний прогресс и время этапа. Краткая сводка попадает в форму отчёта даже без ZIP-архива. При длительном чтении интерфейс реже перерисовывает индикатор прогресса.

Точные причины отдельных обрывов на X383 и ELV пока не подтверждены. В потоке без нумерации ответов дублирование одного кадра с последующей потерей другого может оставить размер файла неизменным.

### 🇬🇧 Changes since RC32

- **CAN Hacker / CarBUS.** ContiTool now parses fragmented USB packets faster and filters out transmit echoes and frames from other channels. Partial writes, serial read failures and receive queue overflows stop the transfer and report the cause.
- **D-PDU and J2534.** Fixed operation cancellation, error reporting after the last transmission and channel reopening. An empty J2534 read no longer returns the previous frame. A transport switch no longer repeats a request if it may have reached the ECU or a reply has already started.
- **ISO-TP, SLCAN and gs_usb.** Fixed frame length validation and frame counting when the block size changes, including on FPK_E clusters. Unrelated traffic no longer extends the response deadline. Large SLCAN buffers are processed faster and the application releases the gs_usb device on disconnect.
- **ARS4B and ELV backups.** Reads complete in a single pass. During a USB delay, the application waits longer for the ELV reply without resending the request. ARS4B resume points advance only after a complete block arrives. Reads stop if the stream loses synchronization.
- **ELV 2Q0 files.** The application recognizes saved 64 KiB DataFlash images by repeated identifiers in their contents, even after a file is renamed. This change only affects offline files.
- **Failure reports.** Logs retain available CAN counters, the last progress value and elapsed time for the current step. The issue form includes a compact summary even without a ZIP attachment. The interface redraws the progress indicator less often during long reads.

The exact causes of some reported X383 and ELV interruptions remain unconfirmed. In an unnumbered stream, a duplicate followed by a missing frame can leave the file size unchanged.

## 2.3.0-rc32 — 2026-12-15

> [!IMPORTANT]
> **RC32** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC32** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC31

- **Точная привязка аппаратных слотов `1..7` радиоключей `FFB` в `09 BCM`.** При адаптации, слиянии `EEL 0x006A` с `09 BCM` и автоматическом восстановлении `FFB` после чтения `IKA/GFA` каждый радиопульт сохраняет свой номер слота иммобилайзера `1..7` (проверяемый прошивкой `09 BCM` по битам `[5:3]` радиопакета), а пустые промежуточные слоты заполняются штатными нулевыми блоками без ошибки `7F 80 02 31`; в CLI `bcm adapt-ffb --ffb-key` добавлен синтаксис `SLOT=SERIAL[:COUNTER]` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **Защита поля `K_ffb` в GUI `09 BCM` и автоподбор частоты при `7F 80 02 22`.** Чтение `GFA` / `IKA` из `09 BCM` больше не перезаписывает вычисленный по `K_c` приборки `17` ключ `K_ffb` устаревшим значением из `NvM 0x02`, а повтор `80 02` при `NRC 0x22` сохраняет номера слотов и байты флагов записей ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **Уточнение правил `Rolling Counter` и окна радиозахвата `09 BCM` в интерфейсе.** Во всех локалях обновлены подсказки по сохранению текущего 24-битного счётчика нажатий для б/у ключей (окно захвата `< 360` с одного нажатия, `360..11 159` с двух нажатий одной кнопки, блокировка радио при разнице `>= 11 160`) и проверке брелоков при выключенном зажигании `KL15 OFF` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).

### 🇬🇧 Changes since RC31

- **Exact `1..7` Hardware Key-Slot Binding for `09 BCM` `FFB` Remotes.** `FFB` adaptation, `EEL 0x006A` + `09 BCM` merging, and post-`IKA/GFA`-read `FFB` restoration now preserve each key's immobilizer slot `1..7` (matched by `09 BCM` firmware against bits `[5:3]` of incoming RF packets) while padding unoccupied intermediate slots with empty zero-serial records so `WFS 80 02` never triggers `7F 80 02 31`; CLI `bcm adapt-ffb --ffb-key` also accepts `SLOT=SERIAL[:COUNTER]` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **`09 BCM` GUI `K_ffb` Protection & `7F 80 02 22` Frequency Retry Fix.** Reading `GFA` / `IKA` from `09 BCM` no longer overwrites a `K_ffb` derived from an active `17` cluster `K_c` with a stale `NvM 0x02` secret, and `80 02` frequency probing on `NRC 0x22` preserves slot indices and record flags ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **Accurate `Rolling Counter` & `09 BCM` RF Capture Window Guidance.** Updated all bundled locales to document preserving stored 24-bit counters on used remotes (`< 360` single-press capture, `360..11,159` two-press same-button resync, `>= 11,160` RF lockout) and testing remotes with ignition `KL15 OFF` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).

## 2.3.0-rc31 — 2026-12-15

> [!IMPORTANT]
> **RC31** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC31** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC30

- **Вычисление радиосекрета `K_ffb` (`AES128_ECB_ENC(K_c, C16)`) для `09 BCM` и расшифровка `EEL 0x006A`.** По образам прошивок `17 FPK_E` (`0x00197720`) и `17 Kombi V850E2` (`0x0020BD50`) исправлена 16-байтная ROM-константа `FPKE_FFB_C16` (`5837cfd1731411120286804d2facaffe`), используемая каналом `WFS Ch 3` (`80 01`) для передачи ключа радиоканала `K_ffb` в `09 BCM` и расшифровки записей радиопультов ДУ из `EEL 0x006A` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **Защита `09 BCM` от записи LF UID транспондеров из `EEL 0x0067` и аддитивное слияние пультов `FFB`.** Устранён ошибочный фоллбэк на LF UID чипов иммобилайзера из `EEL 0x0067` при пустой или очищенной очереди `EEL 0x006A`, добавлена фильтрация ранее ошибочно записанных LF UID из слотов `09 BCM`, а при частичной очереди `EEL 0x006A` после аддитивной привязки ключей (`Mode 5`) существующие радиопульты `09 BCM` автоматически объединяются с новыми пультами из `EEL 0x006A` с сохранением байтов флагов записи ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **Завершение аддитивного обучения ключей (`Mode 5`) на `17 FPK_E`.** При досрочном выходе из `Mode 5` (`learned_keys < allowed_keys`, ответ `7F 2E 7F` на `2E 02E1 00 00 80 01 / 80 00`) счётчик `allowed_keys` в ОЗУ автоматически выравнивается по `learned_keys` (с резервным прямым завершением `immo_mode = 1` на уровне 8) без ложного сообщения об отсутствии ответа узла `0x0E (09 BCM)` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).

### 🇬🇧 Changes since RC30

- **`09 BCM` Radio Channel Key `K_ffb` (`AES128_ECB_ENC(K_c, C16)`) & `EEL 0x006A` Decryption.** Fixed the 16-byte ROM derivation constant `FPKE_FFB_C16` (`5837cfd1731411120286804d2facaffe`, verified in `17 FPK_E` `0x00197720` and `17 Kombi V850E2` `0x0020BD50`) used by `WFS Channel 3` (`80 01`) to derive `K_ffb` for `09 BCM` and decrypt queued UHF remote records in `EEL 0x006A` ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **No `EEL 0x0067` LF Transponder Fallback & Additive `FFB` Remote Merge in `09 BCM`.** Removed the fallback that synthesized `09 BCM` FFB slots from `EEL 0x0067` LF immobilizer transponder UIDs, added automatic filtering of previously written LF UIDs from `09 BCM` slots, and merged existing `09 BCM` UHF remotes with partial `EEL 0x006A` queues produced by `Mode 5` additive key learning while preserving record flags ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).
- **`17 FPK_E` Additive Key Learning (`Mode 5`) Early Finish.** When `2E 02E1 00 00 80 01 / 80 00` returns `7F 2E 7F` because `learned_keys < allowed_keys` in `Mode 5`, ContiTool now clamps `allowed_keys` to `learned_keys` in RAM (with a direct Level-8 exit fallback) instead of misreporting a `0x0E (09 BCM)` Channel 3 timeout ([#355](https://github.com/perkthefox/mqb_contitool/issues/355)).

## 2.3.0-rc30 — 2026-12-14

> [!IMPORTANT]
> **RC30** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC30** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC29

- **Адаптеры `D-PDU` (`VAS 6154 / VNCI`) и запуск операций.** Исправлено исключение `TypeError: LogEntry.__init__() missing 1 required positional argument: 'timestamp'` при старте любой операции с адаптерами `D-PDU` / `VNCI` ([#344](https://github.com/perkthefox/mqb_contitool/issues/344) · [#345](https://github.com/perkthefox/mqb_contitool/issues/345) · [#346](https://github.com/perkthefox/mqb_contitool/issues/346)).
- **Освобождение сессии `D-PDU` после работы с `17 FPK_E` через шлюз `J533`.** Исправлена утечка соединения `FpkeCanLink` в `_managed_fpke_session`, когда уровень доступа 8 уже был открыт по UDS без запуска RAM-моста: сессия `D-PDU` теперь гарантированно освобождается после завершения или ошибки чтения, устраняя блокировку `The D-PDU adapter is busy with another operation` при последующем опросе `09 BCM` и проверке связи ([#347](https://github.com/perkthefox/mqb_contitool/issues/347) · [#348](https://github.com/perkthefox/mqb_contitool/issues/348) · [#349](https://github.com/perkthefox/mqb_contitool/issues/349)).
- **Извлечение `S0 / S1` из ОЗУ и обучение ключей на 134-блочных панелях `17 Kombi / AID Gen 1` (`ПО 4191`).** По таблице секций `GHS .secinfo` прошивки `SW 4191` (`5G1 920 791 / A / B`, `5G1 920 895 / 985 B`) уточнены размер `.EEL_Data` (`0x270`) и раскладка `.secdata` (`0x944 Б`: полное 126-байтное зеркало `EEL 0x0068`, смещения `Slot A/B`, `S0 || S1` и `slots_flag`), а также добавлено авточтение `CRC-32(Slot A/B)` из `EEL 0x0068`, если дамп `Dflash.bin` не был открыт заранее ([#342](https://github.com/perkthefox/mqb_contitool/issues/342)).
- **Ранние радары `13 ACC MRR1Plus` (`EV_ACCMRRBoschVW372` до `ПО 0400`).** Блоки без канала `DID 0x0902 (XcpGate)` в прошивке (например, `5Q0 907 572 D` `ПО 0304`) сразу классифицируются как работающие только по чистому `UDS`, открываются без ошибки `7F 2E 31` и отображают точное пояснение о необходимости обновления ПО радара через ODIS-E до `0400+` для доступа по `XCP` ([#343](https://github.com/perkthefox/mqb_contitool/issues/343)).

### 🇬🇧 Changes since RC29

- **`D-PDU` (`VAS 6154 / VNCI`) Adapters & Operation Start.** Fixed `TypeError: LogEntry.__init__() missing 1 required positional argument: 'timestamp'` raised when starting any GUI operation with a `D-PDU` or `VNCI` adapter selected ([#344](https://github.com/perkthefox/mqb_contitool/issues/344) · [#345](https://github.com/perkthefox/mqb_contitool/issues/345) · [#346](https://github.com/perkthefox/mqb_contitool/issues/346)).
- **`D-PDU` Session Release after `17 FPK_E` Gateway UDS Operations.** Fixed an `FpkeCanLink` leak in `_managed_fpke_session` when vendor level 8 was already active over `J533` UDS without starting the RAM bridge, preventing `The D-PDU adapter is busy with another operation` on subsequent `09 BCM` operations and connection checks ([#347](https://github.com/perkthefox/mqb_contitool/issues/347) · [#348](https://github.com/perkthefox/mqb_contitool/issues/348) · [#349](https://github.com/perkthefox/mqb_contitool/issues/349)).
- **RAM `S0 / S1` Extraction & Key Learning on 134-Block `17 Kombi / AID Gen 1` (`SW 4191`).** Added exact `GHS .secinfo` `.EEL_Data` (`0x270`) and `.secdata` (`0x944 B`) offsets for 134-block V850E2 `SW 4191` clusters (`5G1 920 791 / A / B`, `5G1 920 895 / 985 B`) and automatic `CRC-32(Slot A/B)` lookup from `EEL 0x0068` when no `Dflash.bin` dump is pre-loaded ([#342](https://github.com/perkthefox/mqb_contitool/issues/342)).
- **Early `13 ACC MRR1Plus` Radars (`EV_ACCMRRBoschVW372` prior to `SW 0400`).** Units whose firmware predates `DID 0x0902 (XcpGate)` (such as `5Q0 907 572 D` `SW 0304`) are now classified as pure-`UDS` (`XCP` unavailable), open directly over `UDS` without hitting `7F 2E 31`, and explain that an ODIS-E update to `SW 0400+` is required for `XCP` memory access ([#343](https://github.com/perkthefox/mqb_contitool/issues/343)).

## 2.3.0-rc29 — 2026-12-14

> [!IMPORTANT]
> **RC29** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC29** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

### 🇷🇺 Что изменилось после RC28

- **Калькулятор WFS5 `S0 / S1` и 32 Б `Dealer Sync` по известным `CS` (`AKL`) + иммо-дата VVDI / Autel.** Расчёт `S0 / S1` и 32-байтной строки синхронизации дилерского ключа Megamos AES по `CS` блоков для всех конфигураций `00..23` (`ECU`, `TCU`, `ELV`, `OCU`, `MSG_2..MSG_4`, `VTS`) с проверкой пересечений байтов, линейным обращением `CRC-32` над `GF(2)` и контролем покрытия `partners_mask` (`0x41`). Доступен из меню «Файл», вкладок иммобилайзера и ключей `17 FPK_E` / `17 Kombi`, мастера обучения ключей через катушку LF и из CLI (`fpke calc-sync`, `kombi calc-sync`).
- **Подбор `2B ELV CS` по CAN без вскрытия защёлки (`UDS 22 02F9`).** При известных `ECU CS + TCU CS + CRC-32(Slot A)` остаётся ровно 256 кандидатов `ELV CS` — один read-only запрос `22 02E0 -> 22 02F9` по Komfort CAN или через OBD-II (`via_gateway`) находит родной `ELV CS` без чтения DataFlash защёлки (кнопка в калькуляторе и `elv recover-cs`).
- **Импорт и сохранение 189-байтной иммо-даты приборки (формат VVDI2 / Key Tool Plus / Autel).** Прямое открытие контейнеров `EEL 0x68 + 0x67 + 0x66` (`189 Б`), кнопка «Сохранить иммо-дату» (`fpke/kombi export-mqb-immo`), сравнение паспортов и перенос донора `A -> B`.
- **Панели `17 Kombi VDD` и обучение ключей.** Исправлено смещение `immo_flags` (`EEL 0x68+0x45` / `RAM +0x43`) и адреса ОЗУ `5NA 920 850 *` (`SW 0310 / 0312`), чтобы обученный ключ получал признак дилерского и панель корректно выходила из `Key mode 1-1`. Исправлена регрессия `RC28` с разделением кеша сессии `ecu_kind="kombi"`, добавлены показ/вставка 64-HEX строки `Dealer Sync` и новые идентификаторы панелей `Kombi`. [#337](https://github.com/perkthefox/mqb_contitool/issues/337) · [#341](https://github.com/perkthefox/mqb_contitool/pull/341) (спасибо `@zzHAMZAzz`!)
- **Блок `09 BCM` (радиопульты `FFB`).** При адаптации пультов по приборке сохраняются оригинальные серийные ID брелоков в `09 BCM`, если очередь `EEL 0x006A` в приборке пуста (`0xFF`), а при смене частоты записи `0x006A` перешифровываются под выбранную частоту.
- **Радары `13 ACC MRR` (Bosch) и `13 ACC ARS4B` (`2Q0`).** Исправлена работа с радарами `3QF 907 561 D` (`SW 0650..0780`) ([#340](https://github.com/perkthefox/mqb_contitool/issues/340)). Для `13 MRR` добавлены распиновка разъёма `T8`, рекомендации совместимых `.frf` для неподдерживаемых версий ПО, патч проверки RSA в бутлоадере `FBLV` (для прошивки неподписанных `.odx`), патч проверки RSA `SWaP / FSC` (приём строк активации с нулевой подписью `00..00`) и замена публичного ключа `SWaP RSA-1024` с генерацией `FSC`. Расширен поиск точек `CP` и ОЗУ `VFBL` на неподтверждённых прошивках `2Q0 ARS4B` ([#336](https://github.com/perkthefox/mqb_contitool/issues/336)).
- **Адаптеры `VNCI`.** При выборе или обнаружении клонов `VNCI` в GUI и CLI выводится предупреждение о нестабильной работе драйвера, риске повреждения блока при записи и минимальном приоритете рассмотрения обращений по сбоям `VNCI`.

### 🇬🇧 Changes since RC28

- **WFS5 `S0 / S1` & 32-Byte `Dealer Sync` Calculator from Module `CS` (`AKL`) + VVDI / Autel Immo Data.** Solves `S0 / S1` and the 32-byte Megamos AES dealer key sync string from known module `CS` values across all `00..23` configurations (`ECU`, `TCU`, `ELV`, `OCU`, `MSG_2..MSG_4`, `VTS`) with byte-overlap verification, linear `GF(2)` `CRC-32` inversion, and `partners_mask` (`0x41`) coverage warnings. Available from the File menu, `17 FPK_E` / `17 Kombi` tabs, the stock LF coil key learning wizard, and CLI (`fpke calc-sync`, `kombi calc-sync`).
- **Live CAN `2B ELV CS` Recovery without Opening the Lock (`UDS 22 02F9`).** When `ECU CS + TCU CS + CRC-32(Slot A)` are known, only 256 mathematical `ELV CS` candidates remain — one read-only `22 02E0 -> 22 02F9` query over Komfort CAN or OBD-II (`via_gateway`) pinpoints the exact factory `ELV CS` without reading ELV DataFlash (calculator button and `elv recover-cs`).
- **189-Byte Cluster Immo Data Import & Save (VVDI2 / Key Tool Plus / Autel format).** Directly open `EEL 0x68 + 0x67 + 0x66` (`189 B`) containers, export via “Save Immo Data” (`fpke/kombi export-mqb-immo`), compare passports, and use as a Donor `A -> B` source.
- **`17 Kombi VDD` Clusters & Key Learning.** Fixed V850E2 `immo_flags` offset (`EEL 0x68+0x45` / `RAM +0x43`) and `5NA 920 850 *` (`SW 0310 / 0312`) RAM addresses so learned keys retain dealer-key status and clusters exit `Key mode 1-1` cleanly. Fixed the `RC28` `ecu_kind="kombi"` cached-link regression, added 64-HEX `Dealer Sync` display/paste, and expanded recognized `Kombi` identifiers. [#337](https://github.com/perkthefox/mqb_contitool/issues/337) · [#341](https://github.com/perkthefox/mqb_contitool/pull/341) (thanks `@zzHAMZAzz`!)
- **`09 BCM` Remote Controls (`FFB`).** Syncing from the cluster now preserves existing `09 BCM` remote serial IDs when cluster queue `EEL 0x006A` is empty (`0xFF`) and re-encrypts `0x006A` entries when changing RF frequency.
- **`13 ACC MRR` (Bosch) & `13 ACC ARS4B` (`2Q0`) Radars.** Fixed detection and key readout on `3QF 907 561 D` (`SW 0650..0780`) ([#340](https://github.com/perkthefox/mqb_contitool/issues/340)). Added `T8` Bosch MRR bench pinout, compatible `.frf` upgrade suggestions for unsupported firmware, `FBLV` bootloader RSA signature check bypass (for custom `.odx` flashing), `SWaP / FSC` RSA check bypass (accepting zero-signature `00..00` activation strings), and custom `SWaP RSA-1024` public key replacement with `FSC` signing. Expanded heuristic `CP` site and `VFBL` RAM probing on unverified `2Q0 ARS4B` builds ([#336](https://github.com/perkthefox/mqb_contitool/issues/336)).
- **`VNCI` Adapters.** Selecting or detecting a `VNCI` clone in GUI or CLI displays an explicit warning about driver instability, bricking risks during flash writes, and lowest issue-triage priority for `VNCI`-related failures.

## 2.3.0-rc28 — 2026-12-13

> [!IMPORTANT]
> **RC28** — тестовая сборка ветки 2.3. Для повседневной работы с J533 доступна [стабильная версия v2.2.1a](https://github.com/perkthefox/mqb_contitool/releases/latest). Перед записью сохраните резервную копию своего блока.
>
> **RC28** is a preview of the 2.3 branch. For daily J533 work, [v2.2.1a remains the stable release](https://github.com/perkthefox/mqb_contitool/releases/latest). Back up your ECU before writing.

| Выбор блока · ECU selection | Обзор 2Q0 · Radar overview |
|:---:|:---:|
| [![Выбор блока на схеме автомобиля](https://raw.githubusercontent.com/perkthefox/mqb_contitool/v2.3.0-rc28/assets/screenshots/ru_reskin_start.png)](https://raw.githubusercontent.com/perkthefox/mqb_contitool/v2.3.0-rc28/assets/screenshots/ru_reskin_start.png) | [![2Q0 radar overview](https://raw.githubusercontent.com/perkthefox/mqb_contitool/v2.3.0-rc28/assets/screenshots/en_reskin_radar.png)](https://raw.githubusercontent.com/perkthefox/mqb_contitool/v2.3.0-rc28/assets/screenshots/en_reskin_radar.png) |

### 🇷🇺 Что изменилось после RC27

- **Интерфейс.** Выбирайте блок на схеме автомобиля или в списке. Для работы без адаптера перетащите папку или файлы в окно. Основное действие видно сразу, дополнительные команды собраны в меню. Плавные переходы можно отключить в настройках.
- **Радар 2Q0.** Вкладка «Обзор» показывает функции в прошивке. Выбор новых значений вынесен в «Параметры», работа с ключами — в отдельную вкладку. Технические данные раскрываются по запросу.
- **Четыре языка.** Русский, английский, турецкий и упрощённый китайский входят в сборку. Сменить язык можно в правом верхнем углу. Через «Вид → Языки и переводы…» можно добавить JSON без перезапуска. [Инструкция](https://github.com/perkthefox/mqb_contitool/blob/v2.3.0-rc28/TRANSLATING.md) · [Набор переводчика](https://github.com/perkthefox/mqb_contitool/releases/download/v2.3.0-rc28/ContiTool-v2.3.0-rc28-translations.zip)
- **Сканирование и ошибки.** После смены языка обновляются предупреждения о совместимости и описания известных ошибок. Запоздалый ответ от предыдущего сканирования больше не заменяет результаты другого блока с тем же адресом.
- **Панели 17.** Исправлено определение `3G0920791D` с ПО `4191` и вариантом `EV_DashBoardVDDMQBAB`. Теперь выбирается Kombi. Ответ по UDS и проверенная поддержка памяти отображаются отдельно. Для панели другого производителя остаётся стандартная диагностика. [#329](https://github.com/perkthefox/mqb_contitool/issues/329) · [#332](https://github.com/perkthefox/mqb_contitool/issues/332)
- **Контроль записи Kombi.** Если проверка не прошла, сообщение различает отсутствие актуальной записи и несовпадение данных, а также указывает файл контрольного чтения. В обоих случаях запись остаётся неподтверждённой. [#327](https://github.com/perkthefox/mqb_contitool/issues/327)
- **D-PDU.** Вторая операция больше не перехватывает занятый адаптер. При закрытии программа ждёт завершения работы с драйвером. Исправлена обработка остановки приёмника, потери связи и отмены отправки. Подтверждения на разных каналах учитываются раздельно.
- **Linux x86_64.** Сборка перенесена на Debian 12 с glibc 2.36. Перед публикацией проверяется запуск программы из распакованного архива.
- **Сборка.** Тесты выполняются параллельно. Повторная локальная сборка использует кеш. В файле `SHA256SUMS` собраны контрольные суммы архивов и образа DMG.

**Ограничения.** Статус «Доступ к памяти не проверен» означает, что совместимость конкретной панели ещё не подтверждена. Отказы и тайм-ауты из [#326](https://github.com/perkthefox/mqb_contitool/issues/326), [#328](https://github.com/perkthefox/mqb_contitool/issues/328), [#331](https://github.com/perkthefox/mqb_contitool/issues/331) и [#332](https://github.com/perkthefox/mqb_contitool/issues/332) требуют повторной проверки на оборудовании.

### 🇬🇧 Changes since RC27

- **Desktop interface.** Select an ECU in the list or on the vehicle diagram. Drop files or a folder into the window to work offline. The main action stays in view, with additional commands in menus. You can turn off transitions in Settings.
- **2Q0 radar.** Overview shows the features found in the firmware. Settings and Keys have their own tabs. Expand Technical details when you need them.
- **Four languages.** Russian, English, Turkish and Simplified Chinese are included. Switch languages in the top right or add a JSON translation under **View → Languages and translations** without restarting. [Guide](https://github.com/perkthefox/mqb_contitool/blob/v2.3.0-rc28/TRANSLATING.en.md) · [Translation kit](https://github.com/perkthefox/mqb_contitool/releases/download/v2.3.0-rc28/ContiTool-v2.3.0-rc28-translations.zip)
- **Bus scans and faults.** Compatibility warnings and known fault descriptions follow the selected language. A late reply from an earlier scan can no longer overwrite results for another ECU at the same address.
- **Instrument clusters.** Corrected detection of `3G0920791D` with software `4191` and variant `EV_DashBoardVDDMQBAB` as Kombi. The UI distinguishes a UDS response from verified memory support. Standard diagnostics remain available for other manufacturers. [#329](https://github.com/perkthefox/mqb_contitool/issues/329) · [#332](https://github.com/perkthefox/mqb_contitool/issues/332)
- **Kombi write verification.** A failed readback now distinguishes a missing current record from a data mismatch and names the saved readback file. In both cases the write remains unconfirmed. [#327](https://github.com/perkthefox/mqb_contitool/issues/327)
- **D-PDU.** A second operation can no longer take over a busy adapter. Closing a session respects outstanding driver calls. ContiTool detects a stopped receiver, connection loss and cancelled sends, and tracks completions separately for each link.
- **Linux x86_64.** The Linux build now runs on Debian 12 with glibc 2.36. The release workflow starts the executable from the extracted archive before publishing.
- **Builds.** Tests run in parallel and local rebuilds reuse cached work. `SHA256SUMS` includes the checksums for all archives and the disk image.

**Known limitations.** “Memory access unverified” means compatibility with that cluster still needs confirmation. The rejections and timeouts in [#326](https://github.com/perkthefox/mqb_contitool/issues/326), [#328](https://github.com/perkthefox/mqb_contitool/issues/328), [#331](https://github.com/perkthefox/mqb_contitool/issues/331) and [#332](https://github.com/perkthefox/mqb_contitool/issues/332) still need hardware testing.

## 2.3.0-rc27 — 2026-12-11

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc27` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc27` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc27` (поверх `2.3.0-rc26`)
- **`13 ACC ARS4B` (`2Q0 907 572`) — активация выбранных лицензий `SWaP / FeC` в ОЗУ (`swap_state_ram` + `UDS 22 3C00`) без ошибок `U101400` (`FSAT_CODING2SWAP_ERR_*`):**
  - Исправлен патч точки `swap_caller` на возврат `1` (`SWaP init READY` = `0x08` в `0x010EA754`; ранее `0` переводил автомат `FSAT_SWaP_Main` в `0x0C NOT READY`, из-за чего `swap_state_ram` оставался заморожен на старых кодах из NvM и при смене кодировки под выбранный пресет `8-3-5-7` загорались `0x031201..0x031204` / `U101400`).
  - В `swap_stub` добавлена строгая проверка границ групп `0x90..0x93` (исключает алиасинг 5-й группы `10009400` на Gen 1 `0155..X371`), а в `swap_check_or_alloc` добавлена живая синхронизация `swap_table_ram` (`row[3] = level`, статус `0xFF` / `0xB0`) на всех **15/15** версиях ПО (`0155..0401`, `P380`, `X371..X390`) — измеряемые величины ODIS (`$3C00`) и карточка ContiTool теперь сразу отображают активные пропатченные `FeC`.
  - Добавлено распознавание радаров со старым патчем `rc26`, предупреждающая плашка в GUI и обновление прошивки в один клик без ошибки `Instruction mismatch`.
- **`CAN Hacker` (`CanHackerBus`) — исправлена регрессия `rc25/rc26` при чтении и записи щитков `17 FPK_E` на Windows:**
  - Убран пост-инициализационный вызов `set_buffer_size(262144, 65536)` (`Win32 SetupComm` после `SetCommState`/`PurgeComm` с размерами `>= 64 КиБ`, младшие 16 бит `0x0000`), срывавший обмен на Windows VCP-драйверах `CAN Hacker` (`stmcdc.sys` / `usbser.sys`), и возвращён проверенный цикл приёма `rc23/rc24`.
- **`17 FPK_E / AID` — распознавание архитектуры `VW48x / WFS5c` (`3G0 920 xxx`, Passat B8 / Arteon), `CP2 / SHE` и `EEL ID > 235`:**
  - На щитках `3G0 920 xxx` (`VW48x`: Passat B8 / Arteon), где мастер иммобилайзера `WFS5c` находится в блоке `05/25 KESSY` (`3Q0 959 435`), а в самой приборке хранятся только `CP / CP2-SHE` и пробег (`EEL 0x66–0x68` пустые с завода), вместо предупреждения `Virgin / blank` теперь отображается статус **`05 KESSY` (`Immo 5c в 05 KESSY`)** с подробным пояснением архитектуры и учётом провижининга `CP2 / SHE` (`EEL 0x74 / 0x90`).
  - В `_refine_eel_ids_from_dflash` добавлено автообучение новых идентификаторов `EEL ID > 235` по упакованной геометрии виртуальных блоков.

### 🇬🇧 What's New in `2.3.0-rc27` (since `2.3.0-rc26`)
- **`13 ACC ARS4B` (`2Q0 907 572`) — live RAM `SWaP / FeC` activation (`swap_state_ram` + `UDS 22 3C00`) eliminating `U101400` (`FSAT_CODING2SWAP_ERR_*`):**
  - Fixed the `swap_caller` patch site to return `1` (`SWaP init READY` = `0x08` in `0x010EA754`; previously `0` left `FSAT_SWaP_Main` in `0x0C NOT READY`, freezing `swap_state_ram` on stale NvM FeCs and raising `0x031201..0x031204` / `U101400` when coded to `8-3-5-7`).
  - Added strict `0x90..0x93` group bounds checking to `swap_stub` (preventing 5th-group `10009400` aliasing on Gen 1 `0155..X371`) and live `swap_table_ram` synchronization (`row[3] = level`, status `0xFF` / `0xB0`) across all **15/15** firmware builds (`0155..0401`, `P380`, `X371..X390`) so ODIS `$3C00` measuring blocks and ContiTool immediately report the patched active FeCs.
  - Added backwards-compatible detection, GUI upgrade banner, and one-click re-patching for units flashed with `rc26`.
- **`CAN Hacker` (`CanHackerBus`) — fixed `rc25/rc26` Windows VCP regression on `17 FPK_E` read/write:**
  - Removed post-open `set_buffer_size(262144, 65536)` (`Win32 SetupComm` after `SetCommState`/`PurgeComm` with `>= 64 KiB` zero-low16 sizes that stalled Windows `stmcdc.sys` / `usbser.sys` CAN-Hacker VCP queues) and restored the `rc23/rc24` reader loop.
- **`17 FPK_E / AID` — `VW48x / WFS5c` (`3G0 920 xxx`, Passat B8 / Arteon) architecture detection, `CP2 / SHE`, and `EEL ID > 235`:**
  - Detects `VW48x` (`3G0 920 xxx`) clusters where the `WFS5c` immobilizer master resides in `05/25 KESSY` (`3Q0 959 435`) and the cluster stores only `CP / CP2-SHE` and odometer (leaving `EEL 0x66–0x68` factory-blank), replacing the misleading `Virgin / blank` warning with an explicit **`05 KESSY` (`Immo 5c in 05 KESSY`)** status and `CP2 / SHE` (`EEL 0x74 / 0x90`) provisioning check.
  - Extended `_refine_eel_ids_from_dflash` to learn `EEL ID > 235` entries from packed virtual-block geometry.

## 2.3.0-rc26 — 2026-12-10

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc26` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc26` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc26` (поверх `2.3.0-rc25`)
- **`09 BCM` (Continental MQBAB) — добавлен профиль `dg_0312` для `5Q0 937 084 DG / DH` SW `0312` (#164, PR #315 — спасибо `@magna413`!):**
  - Добавлен и проверен на живом автомобиле (`5Q0937084DH SW 0312`) профиль адресов ОЗУ **`dg_0312`** (`XCP 0x1BFC7600/01`, извлечение `IKA / GFA / K_ffb` через `XCP + Job 3` и адаптация пультов `FFB`) с интеграцией в автоопределение, CLI (`--profile dg_0312`), выбор профиля в GUI и документацию.
- **`19 J533` RAM-Bridge — автоматическая проверка таблиц `Port_Init` шлюза перед включением `full_port_init` на `ch2` (PR #315 — спасибо `@magna413`!):**
  - В `J533CanBridge` добавлен параметр `full_port_init` (`True / False / None`): на шинах `ch0 / ch1 / ch4 / ch5` по умолчанию сохраняется компактная минимальная настройка выводов (`1 344 Б`), а на `ch2` (`Extended CAN`: радары `13 ACC`) перед загрузкой моста из CFlash шлюза (`0x0000C62C`, `0x18C Б`) вычитываются и сверяются по SHA-256 заводские таблицы `Port_Init` (`3Q0 907 530` SW `5xxx / 6xxx`), чтобы полная конфигурация портов `P8/P9/P11/P12/P18/P20` (`P12_0 = CAN2TX`) применялась только на совместимых ревизиях платы.
- **`13 ACC MRR` (Bosch) — уточнена классификация `MRRevo14F Gen1` vs `MRR1Plus` (`VW372`) (PR #318 — спасибо `@magna413`!):**
  - Радары `3Q0 907 572 A/B/C` (`SW 0130 / 0192 / 0194 / 0196`, `EV_ACCBOSCHVW48X`, `ACC BOSCH MQBJ428`, маркер `SecNv 0x01`, `MPC5674K`) теперь корректно именуются **`MRRevo14F Gen1`**, а имя **`MRR1Plus`** сохранено за радарами `VW372` (`5Q0 907 572 A..K`, `EV_ACCMRRBoschVW372`, `MRR1 VW MQB`, маркер `SecNv 0x10`). Дополнительно расширено распознавание `MQBJ428` в `mrr_support_info`.

### 🇬🇧 What's New in `2.3.0-rc26` (since `2.3.0-rc25`)
- **`09 BCM` (Continental MQBAB) — `dg_0312` profile for `5Q0 937 084 DG / DH` SW `0312` (#164, PR #315 — thanks `@magna413`!):**
  - Added and car-verified the **`dg_0312`** SRAM profile (`XCP 0x1BFC7600/01`, `XCP + Job 3` `IKA / GFA / K_ffb` readout, and `FFB` remote key adaptation), wired across auto-detection, CLI (`--profile dg_0312`), the GUI profile selector, and documentation.
- **`19 J533` RAM-Bridge — automatic `Port_Init` table verification on `ch2` (`full_port_init`) (PR #315 — thanks `@magna413`!):**
  - Added `full_port_init` (`True / False / None`) to `J533CanBridge` and `build_j533_can_bridge_applet`: `ch0 / ch1 / ch4 / ch5` keep the compact minimal pin setup (`1,344 B`) by default, while `ch2` (`Extended CAN`: `13 ACC` radars) reads the gateway's own `Port_Init` tables (`0x0000C62C`, `0x18C B`) in the RAM-Loader and replays the full stock `P8/P9/P11/P12/P18/P20` (`P12_0 = CAN2TX`) configuration only when `SHA-256` matches verified `3Q0 907 530` `5xxx / 6xxx` hardware.
- **`13 ACC MRR` (Bosch) — accurate `MRRevo14F Gen1` vs `MRR1Plus` (`VW372`) naming (PR #318 — thanks `@magna413`!):**
  - Named `3Q0 907 572 A/B/C` (`SW 0130 / 0192 / 0194 / 0196`, `EV_ACCBOSCHVW48X`, `ACC BOSCH MQBJ428`, `SecNv` marker `0x01`, `MPC5674K`) **`MRRevo14F Gen1`**, keeping **`MRR1Plus`** exclusively for `VW372` Golf 7 units (`5Q0 907 572 A..K`, `EV_ACCMRRBoschVW372`, `MRR1 VW MQB`, `SecNv` marker `0x10`), and extended `mrr_support_info` matching for `MQBJ428` system names.

## 2.3.0-rc25 — 2026-12-10

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc25` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc25` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc25` (поверх `2.3.0-rc24`)
- **`19 J533` RAM-Bridge — передача на `ch2` (`Extended CAN`, радары `13 ACC`) и валидация до входа в загрузчик (#309):**
  - В апплет `build_j533_can_bridge_applet` добавлена полная заводская инициализация `Port_GstConfiguration` для портов `P0, P1, P8, P9, P11, P12, P18, P20`, включая **`P12_0 = CAN2TX`** (`PMC12=0x0001, PM12=0xFFF8, PIS12=0x0005`), отсутствие которой переводило `RS-CAN ch2` в `B0ERR` при передаче кадров на радары `13 ACC`.
  - В `J533CanBridge.start()` сборка апплета и проверка лимита `build_loader_packet` теперь выполняются до перевода шлюза в `FBL / RAM-Loader`.
- **`13 ACC MRR` (Bosch Gen 1 / Gen 2) — прошивка Gen 2, быстрое чтение `0x77E` на D-PDU RawMode и `CAN Hacker` (#309):**
  - Исправлен адрес таймштампа `sbc_last_tb_addr` внешнего сторожевого таймера Bosch SBC Window-Watchdog во всех четырёх профилях `MPC5675K` Gen 2 (`0682: 0x40016EF8`, `X720: 0x400176F0`, `0771: 0x40017C78`, `0780: 0x40017C90` — ранее смещение `+0x70` указывало на таймштамп планировщика ОС и приводило к сбросу радара на старте записи сектора).
  - В драйвере быстрого чтения `0x77E` (`mrr_build_fast_read_ram_driver`) маскируются все 64 почтовых ящика `FlexCAN_A` (`IMASK1 = 0`, `IMASK2 = 0`), соблюдается порядок перевода `MB31.CS → TX INACTIVE` перед записью `MB31.ID` на входе и выходе, а длительность одной пачки в `Can_RxIsr` ограничена безопасным окном SBC (`24` кадра / `192 Б` на Gen 2, `48` кадров / `384 Б` на Gen 1).
  - Разрешено быстрое чтение `0x77E` (`~25–27 КиБ/с`) на адаптерах **D-PDU в RawMode** (`every_id_raw=True`, VAS 6154A / VNCI) с ротацией TX-очереди и автоматическим откатом на `XCP SHORT_UPLOAD` при `can.CanError` / таймауте.
  - В `CanHackerBus` размер приёмного буфера `usbser.sys` увеличен до `256 КиБ` с мгновенным дочитыванием хвоста пачки после пробуждения `read(1)`.
- **`13 ACC ARS4B` (`2Q0 907 572`) — запись ключей `IKA / GFA` без `7F 2E 21`, профиль `0401` и подавление ошибок CP:**
  - Добавлен проверенный профиль прошивки **`0401` (`2Q0907572AC`, `FL_2Q0907572AC_0401___S.odx`)**.
  - Устранён отказ `UDS 7F 2E 21` (`busyRepeatRequest` при `KS_Ready = 0`) при записи `IKA (0x00BE)` и `GFA (0x00BD)` на радарах с `CP OFF`: на уже прошитых блоках `can_ars4b_write_keys` автоматически разблокирует `CP_IsInitialized` (`cp_block_ram + 0x0C = 1`) по XCP (включая автоматический подъём RAM-моста `J533` за шлюзом и выход из аппаратного `uds_session` на D-PDU) без перепрошивки, а новые патчи с `CP OFF` сразу возвращают `CP_IsInitialized() = 1` со старта.
  - В GUI и CLI (`--suppress-cp-errors`) добавлено опциональное подавление ошибок автомата CP (`U110000`, `U110100`, `U111400`) для всех 15 версий ПО `0155..0401`, `P380`, `X371..X390`.
- **`17 FPK_E / AID` — защита области `ICU-S2 SHE` (`0xF800..0xFFFF`) при записи DataFlash (#312):**
  - На панелях RH850 с активным модулем `ICU-S2` (`ICUSD`, в т.ч. `83A920800B SW 4192`) верхние 2 КиБ DataFlash (`0xF800..0xFFFF`, выше потолка `992` блоков `R_FDL`) исключены из ложной маски `BCST`, `tail_diff_128_offsets` и erase-only заданий `FACI`, а при аппаратной блокировке `ERSERR / PRGERR` на `>= 0xF800` безопасно пропускаются без срыва восстановления панели.

### 🇬🇧 What's New in `2.3.0-rc25` (since `2.3.0-rc24`)
- **`19 J533` RAM-Bridge — `ch2` (`Extended CAN`, `13 ACC` radars) TX pinmux & pre-loader validation (#309):**
  - Replays the complete stock `Port_GstConfiguration` across Ports `0, 1, 8, 9, 11, 12, 18, 20` in `build_j533_can_bridge_applet`, including **`P12_0 = CAN2TX`** (`PMC12=0x0001, PM12=0xFFF8, PIS12=0x0005`), fixing `RS-CAN ch2` `B0ERR` TX failures on `13 ACC` radars.
  - Pre-builds and validates the bridge loader packet in `J533CanBridge.start()` before entering `FBL / RAM-Loader`.
- **`13 ACC MRR` (Bosch Gen 1 / Gen 2) — Gen 2 flashing, D-PDU RawMode `0x77E` fast-read & `CAN Hacker` burst buffering (#309):**
  - Corrected `sbc_last_tb_addr` to the real Bosch SBC Window-Watchdog timestamp across all four `MPC5675K` Gen 2 profiles (`0682: 0x40016EF8`, `X720: 0x400176F0`, `0771: 0x40017C78`, `0780: 0x40017C90`), preventing SBC watchdog resets during sector flashing.
  - Hardened `mrr_build_fast_read_ram_driver` to mask all 64 `FlexCAN_A` mailboxes (`IMASK1 = 0`, `IMASK2 = 0`), deactivate `MB31.CS` before changing `MB31.ID` on both entry and restore, and cap `Can_RxIsr` burst duration (`24` frames / `192 B` on Gen 2, `48` frames / `384 B` on Gen 1) inside the SBC open window.
  - Enabled `0x77E` fast-read (`~25–27 KiB/s`) over **D-PDU RawMode** (`every_id_raw=True`, VAS 6154A / VNCI) with TX queue recycling and automatic `SHORT_UPLOAD` fallback on `can.CanError` / timeouts, and enlarged `CanHackerBus` `usbser.sys` RX buffer to `256 KiB` with wakeup burst draining.
- **`13 ACC ARS4B` (`2Q0 907 572`) — `IKA / GFA` writing without `7F 2E 21`, `0401` profile & CP fault suppression:**
  - Added verified profile **`0401` (`2Q0907572AC`, `FL_2Q0907572AC_0401___S.odx`)**.
  - Resolved `UDS 7F 2E 21` (`busyRepeatRequest`, `KS_Ready = 0`) when writing `IKA (0x00BE)` / `GFA (0x00BD)` on `CP OFF`-patched units: `can_ars4b_write_keys` automatically readies `CP_IsInitialized` (`cp_block_ram + 0x0C = 1`) live over XCP (auto-upgrading to the `J533` RAM-bridge behind a gateway or exiting D-PDU `uds_session`) without reflashing, while newly patched `CP OFF` images return `CP_IsInitialized() = 1` on boot.
  - Added optional CP automaton fault-code suppression (`U110000`, `U110100`, `U111400`) in both GUI and CLI (`--suppress-cp-errors`) across all 15 SW builds (`0155..0401`, `P380`, `X371..X390`).
- **`17 FPK_E / AID` — `ICU-S2 SHE` DataFlash region (`0xF800..0xFFFF`) protection (#312):**
  - Protects the top 2 KiB of DataFlash (`0xF800..0xFFFF`, above the 992-block `R_FDL` ceiling) reserved for `ICU-S2 SHE` on `ICUSD`-enabled RH850 clusters (such as `83A920800B SW 4192`), preventing false `BCST` masking, `tail_diff_128_offsets` spillover, and `ERSERR` aborts during DataFlash backup restoration.

## 2.3.0-rc24 — 2026-12-10

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc24` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc24` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc24` (поверх `2.3.0-rc23`)
- **`13 ACC ARS4B` и `19 J533` RAM-Bridge — опрос радара за шлюзом и холодное пробуждение с Bus-Sleep (#305):**
  - В `can_ars4b_status` при работе через шлюз `J533` паспорт (`22 F187 / F189 / 0600`), ошибки DTC (`19 02 FF`), статус `CP / SWaP / VCRN` (`22 3C00 / 3C0A`) и проверка шлюза XCP (`27 03/04 → 2E 51CC 01`) теперь всегда выполняются сначала по штатной UDS-маршрутизации `J533` без перезапуска шлюза. На стоковых серийных (`не-X`) прошивках (`0233`, `0397` и др., где XCP закрыт заводом `0x2345`) RAM-мост при открытии карточки радара не запускается, а при открытом XCP (`X390` или патченное ПО) любая ошибка моста мягко деградирует до UDS-данных и всё равно открывает карточку радара.
  - В апплете прозрачного RAM-моста `build_j533_can_bridge_applet` (RH850/F1L `RSCAN0`) исправлена проверка готовности TX-буферов (`TMSTSp & 0x09` = `TMTRM | TMTSTS == 0` вместо только `TMTSTS`) и повторная подача `TMTAR` (`TMCp = 2`) через границу ACK-ошибки, благодаря чему кадры пробуждения больше не отбрасываются в паузах между повторами, пока одиночный спящий блок на подшине холодно стартует без `ACK`.
  - Добавлены пакетное пробуждение `send_wake_burst()` (`~660 мс` циклических `0x17F00010` `NMH_Gateway` + `0x1B000010` + `0x3C0` `KL15`, перекрывающих холодный старт `S32R274` и `500 мс` окно `EcuM WakeupValidation`), опрос `10 03` / `22 F187` и периодическая синхронная подпитка `NMH` раз в `0,75 с` во время сеансов через RAM-мост.
- **`17 Kombi VDD` — защита `KL15` перед `2E FD E3`, восстановление стертого `EEL 0x0063` и профиль `5F0920861` (#303):**
  - Добавлена обязательная проверка `KL15=ON` перед любым `2E FD E3` (запуск `0x3C0` keepalive на прямом CAN и предпроверка активной ошибки `U140500` на `19 J533` при работе за шлюзом), барьер готовности миграции сектора EEL (`0xEF000100`) после `2E FD E3` и быстрый выход из `7F 3D 10` (`≤ 2` попыток вместо 11-минутного цикла) с пошаговой инструкцией по `KL15`.
  - Реализовано автоматическое восстановление панелей с обнулённым/стёртым блоком ключей `EEL 0x0063` как до перезагрузки (`FF×16`), так и после перезагрузки на резервных ROM-ключах `SL6 / SL7` (`FD11 ID 0300000007013f003110090008d004`) с прямой записью `EEL` через `2E FD11 0A 00` и повторной авторизацией `SL 7` при сбросе сессии `10 60`.
  - В список проверенных панелей добавлена **`5F0920861` (`SEAT Kombi MQB V850E2 ПО 2210`, дамп `8 321 Б`)**.

### 🇬🇧 What's New in `2.3.0-rc24` (since `2.3.0-rc23`)
- **`13 ACC ARS4B` & `19 J533` RAM-Bridge — gateway status routing & cold Bus-Sleep wakeup (#305):**
  - `can_ars4b_status` behind a `J533` gateway now reads the UDS passport (`22 F187 / F189 / 0600`), DTCs (`19 02 FF`), `CP / SWaP / VCRN` (`22 3C00 / 3C0A`), and probes the `2E 51CC 01` XCP gate over native `J533` UDS routing first without rebooting the gateway. Factory XCP-locked stock series (`non-X`) firmwares (`0233`, `0397`, etc.) skip the RAM-bridge completely during **Read ECU**, while unlocked/patched units enter the bridge only for Step 3 and degrade gracefully to UDS data if 29-bit XCP cannot be reached.
  - Fixed RH850/F1L `RSCAN0` TX-buffer readiness polling in `build_j533_can_bridge_applet` (`TMSTSp & 0x09` = `TMTRM | TMTSTS == 0` instead of `TMTSTS` bit 0 alone) and re-asserted `TMTAR` (`TMCp = 2`) across ACK-error boundaries so wakeup frames are never dropped while a solo sleeping sub-bus ECU cold-boots without ACKing.
  - Added `send_wake_burst()` (`~660 ms` of paced `0x17F00010` `NMH_Gateway` + `0x1B000010` + `0x3C0` `KL15` frames covering `S32R274` cold-boot and the `500 ms` `EcuM WakeupValidation` window), `10 03` / `22 F187` bridge probing, and `0.75 s` synchronous `NMH` keepalive refresh across bridged XCP/UDS sessions.
- **`17 Kombi VDD` — pre-`2E FD E3` `KL15` guard, wiped-`EEL 0x0063` virgin ROM-key recovery & `5F0920861` support (#303):**
  - Enforces `KL15=ON` before issuing `2E FD E3` (`0x3C0` keepalive on direct CAN, active `U140500` check on `19 J533` behind a gateway), waits for EEL sector-migration idle (`0xEF000100`) after `2E FD E3`, and fails fast on repeated `7F 3D 10` (`≤ 2` retries instead of 11 min) with clear `KL15` recovery steps.
  - Automatically recovers clusters with wiped `EEL 0x0063` both pre-reboot (`FF×16`) and post-reboot on virgin ROM `SL6 / SL7` fallback keys (`FD11 ID 0300000007013f003110090008d004`), writing `EEL` blocks via `2E FD11 0A 00` and re-authenticating `SL 7` after `10 60` session drops.
  - Added **`5F0920861` (`SEAT Kombi MQB V850E2 SW 2210`, `8,321 B` dump)** to verified profiles.

## 2.3.0-rc23 — 2026-12-10

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc23` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc23` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc23` (поверх `2.3.0-rc22`)
- **`13 ACC ARS4B` (Continental `2Q0 907 572`, NXP `S32R274` PowerPC `e200z7` VLE) — полная поддержка радара в GUI и CLI:**
  - Работа напрямую по Extended CAN (`0x757 → 0x7C1` UDS, `0x1BFEBA00 → 0x1BFEBA01` 29-бит XCP) и через прозрачный **RAM-мост `19 J533`** (`ch3 ↔ ch2` с автопоиском подшины `ch2 / ch1 / ch0 / ch4 / ch5`, удержанием `S3_Server` и поддержкой `VAS 6154 / VNCI` в D-PDU RawMode + аппаратный ISO-TP `0x757/0x7C1`).
  - Поддержка всей линейки прошивок `2Q0 907 572` (`0155..0397`, `P380`, `X371..X390`): деактивация Component Protection (`CP OFF`), 4-групповая активация функций `SWaP / FeC` (`1000900x..1000930x` — `ACC High 210 Stop&Go`, `pACC`, `TJA`, `AWV` с защитой пешеходов и велосипедистов), пересчёт CRC-32 и снятие автоблокировки XCP (`0x51CC` / `0x2345`).
  - Быстрое чтение памяти по 240-байтному `XCP UPLOAD (0xF5)` (с авто-переходом в `VFBL` на старых ревизиях) и ускоренная UDS-запись `TransferData (0x36)` блоками по `4093 Б` со встроенным подписанным драйвером `DB_30`, парной прошивкой калибровок `DB_51` из `.odx / .frf` (предотвращает ошибку `B200087`) и автоматическим открытием `Launch-Gate` (`NvM блок 6`).
  - Работа со стоковыми серийными (`не-X`) прошивками с закрытым XCP (`0x2345`): чтение статуса `CP`, лицензий `SWaP/FeC` и `VCRN` по чистому UDS (`22 3C00 / 3C0A`), прямая расшифровка ключей `IKA / GFA / KS_META` из `K_NVM (0x00F9D3DD)` и кластеров `AUTOSAR FEE (0x00808000..0x00817FFF)` с проверкой `CRC-16` через `VFBL`, прошивка заводских `.odx / .frf` по UDS без XCP, явный выбор пользователем инженерного `X-ODX` для открытия XCP и полная база **461 кода DTC ODIS** (`EV_ACCMRRCONTIVW376`).
- **`2B ELV` (Marquardt `EV_ELVMarqMQBA0` на ST `SPC560D`: `3Q0 905 861 B/C`, `2Q0 905 861`, `ПО 0020`) — безопасное чтение `64 КБ DataFlash`:**
  - Автораспознавание платформы `SPC560D` против `Renesas V850` по UDS-паспорту до любых чтений памяти (исключён сброс `Machine Check` при обращении к `0xFF200000` на `ПО 0020`), вычитка 4 банков `DataFlash` (`0x00800000..0x0080FFFF`, `64 КБ`) по `0x1BFD8A0B/0A` (напрямую и через RAM-мост `J533`) и оффлайн/онлайн инспектор записей `C90FL_EEE`.
- **`17 FPK_E / AID` — восстановление приборок со стёртым `DataFlash` (#302) и сборка без `UPX`:**
  - Добавлено восстановление профиля ПО (`4192`, `83a` и др.) из выбранного бэкапа `Dflash.bin` / `fpke_report.json` и автоподбор смещения возврата стека при пустых `22 F187 / F189` после прерванной записи `DataFlash` (#302), учтён `120 МГц` заголовок пула `FDL`, а в `scripts/build_release.py` включён флаг `--noupx` для исключения ложных срабатываний антивирусов.

### 🇬🇧 What's New in `2.3.0-rc23` (since `2.3.0-rc22`)
- **`13 ACC ARS4B` (Continental `2Q0 907 572`, NXP `S32R274` PowerPC `e200z7` VLE) — full Desktop GUI & CLI radar support:**
  - Works over direct Extended CAN (`0x757 → 0x7C1` UDS, `0x1BFEBA00 → 0x1BFEBA01` 29-bit XCP) and through the **`19 J533` transparent RAM-Bridge** (`ch3 ↔ ch2` with `ch2 / ch1 / ch0 / ch4 / ch5` sub-bus auto-discovery, `S3_Server` keep-awake, and `VAS 6154 / VNCI` D-PDU RawMode + hardware ISO-TP `0x757/0x7C1`).
  - Covers the entire `2Q0 907 572` firmware lineup (`0155..0397`, `P380`, `X371..X390`): Component Protection defeat (`CP OFF`), 4-group `SWaP / FeC` feature activation (`1000900x..1000930x` — `ACC High 210 Stop&Go`, `pACC`, `TJA`, `AWV` pedestrian/cyclist protection), CRC-32 recalculation, and XCP gate unlock (`0x51CC` / `0x2345` relock bypass).
  - Fast 240-byte `XCP UPLOAD (0xF5)` memory dumps (with automatic `VFBL` speed upgrade on older revisions) and high-speed `4,093 B` UDS `TransferData (0x36)` programming using the built-in signed `DB_30` flash driver, paired `DB_51` calibration flashing from `.odx / .frf` (preventing `B200087`), and automatic `Launch-Gate` (`NvM block 6`) queuing.
  - Full handling of factory XCP-locked (`0x2345`) series (`non-X`) firmwares: non-intrusive UDS `CP / FeC / VCRN` status (`22 3C00 / 3C0A`), direct `VFBL` decryption of `IKA / GFA / KS_META` from `K_NVM (0x00F9D3DD)` + `AUTOSAR FEE (0x00808000..0x00817FFF)` with `CRC-16` verification, pure-UDS signed `.odx / .frf` flashing, explicit user-selected `X-ODX` XCP unlock, and **461 ODIS DTC definitions** (`EV_ACCMRRCONTIVW376`).
- **`2B ELV` (Marquardt `EV_ELVMarqMQBA0` on ST `SPC560D`: `3Q0 905 861 B/C`, `2Q0 905 861`, `SW 0020`) — safe `64 KB DataFlash` readout:**
  - Identifies `SPC560D` vs `Renesas V850` units via UDS before touching memory (preventing `Machine Check` resets on `0xFF200000`), dumps all four 16 KB `DataFlash` blocks (`0x00800000..0x0080FFFF`, `64 KB`) over `0x1BFD8A0B/0A` (direct and via `J533` RAM-Bridge), and adds a `C90FL_EEE` record inspector.
- **`17 FPK_E / AID` — erased-`DataFlash` cluster recovery (#302) & `--noupx` release packaging:**
  - Recovers the exact `sw_profile` (`4192`, `83a`, etc.) from a selected backup `Dflash.bin` / `fpke_report.json` with automatic saved-return stack probing when live `22 F187 / F189` DIDs are blank after an interrupted erase (#302), recognizes `120 MHz` `FDL` pool headers, and passes `--noupx` in `scripts/build_release.py` to avoid false-positive AV flags.

## 2.3.0-rc22 — 2026-12-07

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc22` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc22` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc22` (поверх `2.3.0-rc21`)
- **`17 FPK_E` — официальная поддержка `83A920800B` (`ПО 4192`) и маршрутизация поколений `4xxx / 5xxx / 6xxx` (#251, #272):**
  - Добавлен проверенный по дампу `Cflash.bin` профиль **`SW 4192`** (`83A920800B`), устраняющий отказ записи DataFlash (`Unexpected saved return`) на этой ревизии ПО.
  - Исправлена маршрутизация поколений прошивок `41xx / 42xx–43xx / 5xxx / 6xxx` (ранее для некоторых номеров деталей выбирался старый профиль `1703` вместо `4193 / 4320 / 5400 / 83a`), а при отказе `UDS 0x23` (`7F 23 33`) на неподтверждённой ревизии ПО выводится понятная диагностика.
- **`17 Kombi VDD` — ожидание 10-минутного таймера `FD11` и новые проверенные панели (#255, #257, #258, #259, #260):**
  - Таймаут ожидания `2E FD11 0E` теперь динамически продлевается (до `750 с`), пока штрафной таймер панели активно отсчитывает секунды вниз — стандартная 10-минутная (`600 с`) блокировка больше не обрывается на `180 с`.
  - В список официально проверенных панелей `17 Kombi VDD` добавлены **`5G1920958A` (`ПО 6420`)**, **`5NA920850B` (`ПО 0310`)**, **`5G1920895B / 5G1920985B` (`ПО 4191`)** и **`5G1920840A / 5G1920940A` (`ПО 6420`)** вместе с их адресами буферов NvM в ОЗУ.
- **`19 Gateway J533` — устойчивость записи `FACI`, прошивка `FRF` на кросс-прошитых блоках `3Q0`, `SWaP` после `ZDC` и окно восстановления (#214, #217, #268, #270):**
  - При сбросе приёма пакета заводским RAM-Loader по межфреймовому таймауту `~150 мс` (`0300020001`, до запуска FACI) добавлена автоматическая пересинхронизация и повтор отправки пакета (#268).
  - Для кросс-прошитых шлюзов внутри семейства `3Q0907530*` (например, ПО `3Q0907530AR 5504` на железе `F191=3Q0907530E / HW 524`) несовпадение `F191/F1A3` переведено в подтверждаемое предупреждение, что позволяет перепрошить `FRF` с нулевым серийником в `F15B` и открыть вход в RAM-Loader (#270); чужие платформы (`5Q0907530` и др.) по-прежнему жёстко блокируются.
  - Чтение статуса функций `SWaP` (`22 3C 00`) автоматически повторяет запрос при `NRC 0x21` (`busyRepeatRequest`) сразу после записи параметрии `ZDC` (#217).
  - Окно **«Залить бэкап в блок»** корректно пропускает read-only дампы `Eeprom.bin` и `Opbt.bin` без ошибки `KeyError: 'eeprom'` (#214).
- **`09 BCM` — поддержка `5Q0937086AJ` (`ПО 0112`) и резервный триггер `80 01` (#169):**
  - Номер `5Q0937086AJ` добавлен в профиль `s_0112`, а при отклонении нулевого триггера `80 01` с кодом `7F 80 01 35` выполняется автоматический повтор с шифрованием под текущий `GFA` из ОЗУ.

### 🇬🇧 What's New in `2.3.0-rc22` (since `2.3.0-rc21`)
- **`17 FPK_E` — official `83A920800B` (`SW 4192`) profile & `4xxx / 5xxx / 6xxx` generation routing (#251, #272):**
  - Added a dedicated, `Cflash.bin`-verified **`SW 4192`** (`83A920800B`) profile resolving `Unexpected saved return` during DataFlash writes.
  - Fixed SW-generation profile selection for `41xx / 42xx–43xx / 5xxx / 6xxx` revisions (preventing fallback to `1703`) and replaced raw `7f2333` errors on unverified firmware with a clear diagnostic message.
- **`17 Kombi VDD` — live 10-minute `FD11` countdown extension & newly verified clusters (#255, #257, #258, #259, #260):**
  - `_wait_fd11_timer_ready` now dynamically extends the wait window (up to `750 s`) while `2E FD11 0E` is actively counting down, allowing VAG's standard 10-minute (`600 s`) lockout timer to finish cleanly instead of aborting at `180 s`.
  - Added official verified support and NvM staging buffer addresses for **`5G1920958A` (`SW 6420`)**, **`5NA920850B` (`SW 0310`)**, **`5G1920895B / 5G1920985B` (`SW 4191`)**, and **`5G1920840A / 5G1920940A` (`SW 6420`)**.
- **`19 Gateway J533` — `FACI` packet retry, cross-flashed `3Q0` `FRF` override, post-`ZDC` `SWaP` retry & Restore dialog fix (#214, #217, #268, #270):**
  - Automatically re-syncs and retries RAM-Loader packet uploads if a `>150 ms` host OS/USB stall triggers `0300020001` before FACI runs (#268).
  - Allows user-confirmed `FRF / ODX` flashing across `3Q0907530*` hardware revisions (e.g. `3Q0907530AR SW 5504` on `F191=3Q0907530E / HW 524`) to clear non-zero ODIS `F15B` tester serials while keeping non-`3Q0907530` hardware strictly blocked (#270).
  - Retries `UDS 22 3C 00` on `NRC 0x21` (`busyRepeatRequest`) right after `ZDC` dataset commits (#217) and skips read-only `Eeprom.bin` / `Opbt.bin` files cleanly in `RestoreDialog` (#214).
- **`09 BCM` — `5Q0937086AJ` (`SW 0112`) & encrypted `80 01` trigger fallback (#169):**
  - Added `5Q0937086AJ` to profile `s_0112` and added an automatic GFA-encrypted `80 01` retry when a zero-payload trigger is rejected with `7F 80 01 35`.

## 2.3.0-rc21 — 2026-12-05

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc21` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc21` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc21` (поверх `2.3.0-rc20`)
- **`13 ACC MRR` (`5Q0 / 3QF` Gen 2 `MRRevo14F`: `0682`, `X720`, `0771`, `0780`) — статус `0xFF` в диагностическом ответе `UDS 22 3C 00` (#263):**
  - В косметическом диагностическом обработчике `DID 0x3C00` для радаров Gen 2 байт статуса активных функций изменён с внутреннего значения координатора `0x4F` на `0xFF` (по аналогии с `3Q0` Gen 1), чтобы в ODIS по ODX-маске `EV_ACCBOSCHVW416` биты `0x10` (*Configuration*) и `0x20` (*Functions*) отображались как `OK / available` вместо `not OK / not available`.
  - Радары и образы прошивок, ранее пропатченные в `v2.3.0-rc15..rc20` со старым диагностическим статусом `0x4F`, автоматически определяются как требующие обновления `3C00` (`partial / legacy`) и обновляются до `0xFF` (либо откатываются в заводской сток) в 1 клик по кнопке **«Обновить SWaP + 3C00…»** — при этом переписывается только верхний сектор с обработчиком `0x3C00`, а неизменённый сектор координатора пропускается.

### 🇬🇧 What's New in `2.3.0-rc21` (since `2.3.0-rc20`)
- **`13 ACC MRR` (`5Q0 / 3QF` Gen 2 `MRRevo14F`: `0682`, `X720`, `0771`, `0780`) — emit `0xFF` status byte in `UDS 22 3C 00` (#263):**
  - Updated the Gen 2 cosmetic `DID 0x3C00` diagnostic callback to emit status byte `0xFF` instead of the internal coordinator value `0x4F` (matching `3Q0` Gen 1), so ODIS (`EV_ACCBOSCHVW416`) displays bits `0x10` (*Configuration: OK*) and `0x20` (*Functions: available*) cleanly.
  - Radars and firmware dumps previously patched with `v2.3.0-rc15..rc20` (`0x4F` diagnostic byte) are automatically recognized as `partial / legacy` and upgrade to `0xFF` (or restore to factory stock) in 1 click via **“Update SWaP + 3C00…”**, rewriting only the modified `0x3C00` sector while skipping the unchanged coordinator sector.

## 2.3.0-rc20 — 2026-12-05

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc20` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc20` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc20` (поверх `2.3.0-rc19`)
- **`19 Gateway J533` — устранение нерабочего режима удержания кнопки руля `MFL` (`S038 = 0x03`), автолечение дампов `rc17–rc19` и штатная двухкодовая схема `R / Cupra` (`0x70` + `0x71`):**
  - Полная сквозная трассировка тракта `MFL_01 RX (0x00082E14)` → очередь AUTOSAR RTE `MultiKo_MainFunction 20 мс (0x000B487A)` → `FUN_c0864 (0x000C088E)` → `FUN_c046a` в прошивках `SW 5366` и `SW 5504` доказала, почему таймер удержания `S038 = 0x03` (`S038 & 0x02`) физически не срабатывает на кнопках руля: кадры `MFL_01` поступают через событийную очередь RTE (а не каждые `20 мс`), и на следующем же `20 мс` такте при пустой очереди (`r9 == 0`) `FUN_c0864` обнуляет `r13 = 0; r12 = 0` и сбрасывает таймер `S018` в состояние покоя, а при `MFL_Eventcode_1 > 1` выставляет флаг отмены.
  - Из GUI и CLI удалены вводящие в заблуждение настройки удержания одной физической кнопки (`--mfl-long-press` / `--mfl-hold-ms`); все входы руля `MFL` (`0xFD` / `0xFE`) теперь строго записываются с проверенным `S038 = 0x01` (мгновенное срабатывание по приходу кода), `S039 = 0x03`, `S058 = 0x00`. Дампы, ранее сохранённые в `rc17–rc19` (`S038 = 0x03`, `S018/S019`, одиночный `0xFE`, `S039 = 0x04`, `S058 = 0x02`), автоматически восстанавливаются при сохранении (`S036 = 0xFD`, `S038 = 0x01`, `S018 = 0x01`, `S019 = 0x14`).
  - Добавлена заводская двухкодовая схема сенсорной кнопки `R / Cupra` и внешних LIN-модулей (`PF00` / `PO00`): короткое нажатие `0x70` (`0xFD` → `S057[0]`) листает кольцо профилей, а сильное/долгое нажатие `0x71` (`0xFE` → `S057[1]`, `--mfl-second-key 0x71 --mfl-second-ring 6`) напрямую включает выбранный профиль (`Race / Sport / Individual`) с установкой флага прямого перехода `S044 = 0x0042` (`FUN_b4d52` @ `0x000B4DD8`). Также защищён дорожный переключатель `0xE8` (`Switch 1`) на датасетах `PF00` с шайбой `4Motion Active Control`.

### 🇬🇧 What's New in `2.3.0-rc20` (since `2.3.0-rc19`)
- **`19 Gateway J533` — remove broken single-button `MFL` timed hold (`S038 = 0x03`), auto-heal `rc17–rc19` dumps & support factory dual-keycode `R / Cupra` (`0x70` + `0x71`):**
  - End-to-end trace of `MFL_01 RX (0x00082E14)` → `MultiKo_MainFunction` 20 ms queued RTE read (`0x000B487A`) → `FUN_c0864 (0x000C088E)` → `FUN_c046a` across `SW 5366` and `SW 5504` proved why `S038 = 0x03` (`S038 & 0x02`) never fires on real cars: `MFL_01` frames arrive through an event-queued RTE port, so on the next 20 ms tick with an empty queue (`r9 == 0`), `FUN_c0864` initializes `r13 = 0; r12 = 0`, clears `button_pressed`, and aborts the `S018` hold timer back to idle (and also sets `abort_flag` whenever `MFL_Eventcode_1 > 1`).
  - Removed the non-functional single-button hold mode and hold-duration controls from GUI and CLI (`--mfl-long-press` / `--mfl-hold-ms` now fail fast with a clear hardware explanation); all `MFL` inputs (`0xFD` / `0xFE`) strictly emit verified `S038 = 0x01`, `S039 = 0x03`, `S058 = 0x00`. Dumps previously written by `rc17–rc19` (`S038 = 0x03`, modified `S018/S019`, lone `0xFE`, `S039 = 0x04`, `S058 = 0x02`) are automatically repaired on save (`S036 = 0xFD`, `S038 = 0x01`, `S018 = 0x01`, `S019 = 0x14`).
  - Added factory `PF00` / `PO00` dual-keycode support for capacitive `R / Cupra` steering wheels and inline LIN modules: short press `0x70` (`0xFD` → `S057[0]`) cycles the profile ring while firm/long press `0x71` (`0xFE` → `S057[1]`, `--mfl-second-key 0x71 --mfl-second-ring 6`) jumps directly to `Race / Sport / Individual` with single-slot flag `S044 = 0x0042` (`FUN_b4d52` @ `0x000B4DD8`), while protecting the `0xE8` on-road switch (`Switch 1`) on `PF00` `4Motion` knob datasets.

## 2.3.0-rc19 — 2026-12-05

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc19` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc19` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc19` (поверх `2.3.0-rc18`)
- **`19 Gateway J533` — настоящее длинное удержание кнопки руля (`MFL`) и настройка времени удержания (`200–2500 мс`):**
  - Дизассемблирование автомата кнопок прошивок J533 `SW 5366..5504` (`FUN_bb6f2` → `FUN_c0864` → `FUN_c046a`) показало, что `S036 = 0xFD / 0xFE / 0xFB` — это индексы слотов `S057[0..2]` (на сенсорном руле `R` двухступенчатая кнопка шлёт два разных кода `0x70` и `0x71`), а режим удержания задаётся битом `0x02` в `S038` (`Action`, `0x07C7..0x07CB`) совместно с таймерами `S018` (`0x0015`, шаг `10 мс` от базы `0x0006` = `0x000A`, квантование по `20 мс`) и `S019` (`0x0016`).
  - При выборе режима **«По длинному удержанию кнопки»** теперь записываются `S036 = 0xFD`, `S038 = 0x03`, `S018 = hold_ms / 10` (по умолчанию `800 мс`) и `S019 = 255`: короткое нажатие короче порога полностью игнорируется координатором `FPA` и остаётся за штатной функцией кнопки, а удержание дольше порога переключает профиль один раз. При переключении обратно на короткое нажатие восстанавливаются `S038 = 0x01`, `S018 = 0x01`, `S019 = 0x14`.
  - В окне редактора `FPA` (вкладка «Кнопки MODE и руль») и в CLI (`parameterize ... --mfl-long-press --mfl-hold-ms <200..2500>`) добавлена настройка времени удержания в миллисекундах. Дампы от `rc18` с одиночной кнопкой `0xFE` + `S038 = 0x01` автоматически обновляются при сохранении.

### 🇬🇧 What's New in `2.3.0-rc19` (since `2.3.0-rc18`)
- **`19 Gateway J533` — true timed `MFL` long-press mode & customizable hold duration (`200–2500 ms`):**
  - Full disassembly of the J533 button state machine across `SW 5366..5504` (`FUN_bb6f2` → `FUN_c0864` → `FUN_c046a`) established that `S036 = 0xFD / 0xFE / 0xFB` select `S057[0..2]` keycode slots (used by dual-keycode `0x70`/`0x71` capacitive `R` wheels), whereas timed long-press detection is controlled by bit `0x02` of `S038` (`Action` at `0x07C7..0x07CB`) together with header timers `S018` (`0x0015`, `10 ms` units scaled by `u16_be@0x0006 = 10` into `20 ms` ticks) and `S019` (`0x0016`).
  - Selecting **“On long press / hold”** now writes `S036 = 0xFD`, `S038 = 0x03`, `S018 = hold_ms / 10` (default `800 ms`), and `S019 = 255`: short taps released before the threshold are ignored by `FPA` (preserving the button's short-press cluster action), while holding past the threshold cycles the driving profile once. Switching back to short press restores `S038 = 0x01`, `S018 = 0x01`, `S019 = 0x14`.
  - Added customizable hold duration (`200–2500 ms`) in both the `FPA` GUI editor (“MODE & wheel buttons” tab) and CLI (`parameterize ... --mfl-long-press --mfl-hold-ms <200..2500>`). Single-button `rc18` dumps (`0xFE` + `S038 = 0x01`) are automatically upgraded on save.

## 2.3.0-rc18 — 2026-12-04

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc18` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc18` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc18` (поверх `2.3.0-rc17`)
- **`19 Gateway J533` — исправление переключения профилей движения `FPA` кнопкой на руле (`MFL` / `ZDC #4`):**
  - В соответствии с парсером кнопок прошивок `SW 5366..5504` (`FUN_bb6f2`, `FUN_c0864`, `FUN_b2eca`, `FUN_b4d62`) короткое нажатие теперь записывает `S036 = 0xFD` + `S057[0] = keycode`, а длинное удержание — `S036 = 0xFE` + `S057[1] = keycode`.
  - В `S039` (`Loop`, `0x07CC`) всегда записывается `0x03` (ранее при длинном удержании записывалось `0x04`, которое прошивка J533 отбрасывает проверкой `cmp 3; bh`), а в `S058` (`0x081A`) — `0x00` вместо `0x02` (ранее `0x02` блокировало нажатия на автомобилях без меню программируемой кнопки Audi MMI). Ранее сохранённые дампы со старыми `S039 = 0x04` / `S058 = 0x02` автоматически исправляются при пересохранении в редакторе.
  - На автомобилях с шайбой / кнопкой `4Motion Active Control` (`OZ00`, `J600`, ссылка `0xE7..0xEA` на дорожный список `sw=1`) исправлено формирование кольца дорожных профилей в `default_cycle_ring()` и `button_config()` (`[5, 1, 2, 3, 7]` вместо `[2]` или сырого кольца шайбы `[8, 232, 4, 9]`). Заводские датасеты `R / Cupra / RS` с двумя одновременными входами руля (`0xFD` + `0xFE`) сохраняются без потерь при редактировании других вкладок, а резерв `S206..S216` (`0x0EF7..0x10FB`) остаётся нетронутым для совместимости с `SW 5366` / `5388`.
  - Обновлены пресеты `MFL_KEYCODE_PRESETS` (подтверждённые коды LIN `0x0E` / `DID 0x1F07`: `0x19` Голос, `0x23` VIEW, `0x0C` Меню ассистентов, `0x25` Обогрев руля, `0x70`/`0x71` кнопка `R / Cupra`, `0x21` кнопка `*` Audi).

### 🇬🇧 What's New in `2.3.0-rc18` (since `2.3.0-rc17`)
- **`19 Gateway J533` — fix `FPA` driving-profile switching via steering-wheel (`MFL`) button (`ZDC #4`):**
  - Aligned `FpaDataset.configure_buttons()` and `button_config()` with J533 firmware `SW 5366..5504` (`FUN_bb6f2`, `FUN_c0864`, `FUN_b2eca`, `FUN_b4d62`): short press now writes `S036 = 0xFD` + `S057[0] = keycode`, and long press writes `S036 = 0xFE` + `S057[1] = keycode`.
  - Fixed `S039` (`Loop` at `0x07CC`) to always write `0x03` (replacing out-of-range `0x04` rejected by `cmp 3; bh` in firmware) and `S058` (`0x081A`) to write `0x00` instead of `0x02` (which gated presses behind Audi's MMI programmable-button bit). Legacy dumps containing `S039 = 0x04` / `S058 = 0x02` are automatically healed when saved in the FPA editor.
  - Fixed `default_cycle_ring()` and `button_config()` on `4Motion Active Control` datasets (`OZ00` / `J600` with `0xE7..0xEA` sub-switch references) so the on-road profile ring resolves to `[5, 1, 2, 3, 7]` instead of collapsing to `[2]` or copying raw knob entries `[8, 232, 4, 9]`. Dual-MFL factory `R / Cupra / RS` datasets (`0xFD` + `0xFE`) stay untouched when editing other tabs, and `S206..S216` (`0x0EF7..0x10FB`) remain untouched for `SW 5366` / `5388` zero-reserve compatibility.
  - Updated `MFL_KEYCODE_PRESETS` with verified MQB LIN `0x0E` / `DID 0x1F07` button codes (`0x19` Voice, `0x23` VIEW, `0x0C` Assistants menu, `0x25` Heated wheel, `0x70`/`0x71` `R / Cupra`, `0x21` Audi `*` Star/Joker).

## 2.3.0-rc17 — 2026-12-04

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc17` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc17` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc17` (поверх `2.3.0-rc16`)
- **`13 ACC Radar` (MRR) — надёжная работа через VNCI 6154A D-PDU RawMode и защита до стирания Flash ([issues #236](https://github.com/perkthefox/mqb_contitool/issues/236), [#238](https://github.com/perkthefox/mqb_contitool/issues/238), [#244](https://github.com/perkthefox/mqb_contitool/issues/244)):**
  - На адаптерах D-PDU (`VNCI 6154A` / `VAS 6154`) загрузка флеш-драйверов в SRAM переведена на подтверждаемый `XCP DOWNLOAD` + проверка `BUILD_CHECKSUM` вместо неподтверждаемого 29-битного потокового режима RawMode, где USB-паузы клонов VNCI приводили к потере кадров и смещению контрольной суммы.
  - Во всех режимах записи секторов Code Flash контрольная сумма всех трёх SRAM-областей драйвера теперь принудительно проверяется через `BUILD_CHECKSUM` **строго до переключения `synch_slot` и до стирания сектора Flash**.
  - Увеличен счётчик ожидания кадра `wait_rx` в обоих SRAM-драйверах (`0x00200000 → 0x00A00000`, ~`1.2 с`), добавлена склейка буферизованных дубликатов `0x77E READY` (без задержки `0.1 с` на `slcan`), фильтрация устаревших in-flight повторов и запоздалых `FF 00` DTO перед первым пакетом, а также микро-пейсинг `1.5 мс` между кадрами на D-PDU.
- **`13 ACC Radar` (MRR) — пробуждение подшины J533 (`NMH_Gateway 0x17F00010`), удержание `S3Server` и автопоиск `ch4` ([issues #242](https://github.com/perkthefox/mqb_contitool/issues/242), [#246](https://github.com/perkthefox/mqb_contitool/issues/246)):**
  - В `send_wake_pulse()` добавлены кадры VW `NMH_Gateway` (`0x17F00010`), совпадающие с аппаратным RX-фильтром FlexCAN радаров `5Q0907572` / `3QF907561`. Перед входом шлюза `19 J533` в RAM-мост (и между перебором подшин) радар переводится в `10 03` + `3E 00` для удержания 5-секундного таймера `S3Server`, пока шлюз перезапускается. В автопоиск подшин RAM-моста добавлен канал `ch4` (`ch2 → ch0 → ch1 → ch4 → ch5`).
  - Для ранних прошивок `EV_ACCMRRBoschVW372` (`5Q0907572D` SW `0304`, [#242](https://github.com/perkthefox/mqb_contitool/issues/242)), отклоняющих запись `DID 0x0902` с `NRC 0x31`, добавлен fallback через `10 4F` и понятная диагностика на русском и английском.
  - В режиме восстановления `FBLv` через штатную маршрутизацию шлюза ([#243](https://github.com/perkthefox/mqb_contitool/issues/243)) скорректирован интервал опроса `10 02` (`35 мс`) и добавлено предупреждение о задержке ретрансляции J533 при бутлупе.
- **`13 ACC Radar` (`5Q0907572P` / `3QF907561D` SW `0682`) — хэши профиля и диагностика `B201200 (DATASET_MISMATCH)` на столе ([issue #237](https://github.com/perkthefox/mqb_contitool/issues/237)):**
  - В профиль `0682` добавлены эталонные SHA-256 стокового и пропатченного образа `DB_10FLASHDATA_0682.bin`. Статический анализ прошивки `0682` подтвердил отсутствие каких-либо проверок CRC прикладного Code Flash (`0x00042000..0x001FFFFF`) и установил точную причину появления `B201200` (`0x201000`, `Dem_EventId = 0x7C`): флаг несоответствия марки/модели сохраняется в `DFLASH0` (`NvM` блок `0x25`) при записи параметрии на столе без CAN-сигналов `Systeminfo_01` / `Diagnose_01` от шлюза и маскируется менеджером `Dem` (`EnableCondition 0`), пока активна блокировка CP/SWaP. При обнаружении активного `0x201000` после операций CP/SWaP выводится подробная подсказка.
- **`19 Gateway J533` — сопоставление таблицы ZDC по смещению `DataFlash` на `SW 5304` (`ODX 013023`) и диагностика `FBL EraseMemory` ([issues #241](https://github.com/perkthefox/mqb_contitool/issues/241), [#245](https://github.com/perkthefox/mqb_contitool/issues/245)):**
  - Исправлен разбор таблицы дескрипторов ZDC в `parse_cflash_zdc_upload_map()`: строки таблицы в `Cflash.bin` теперь сопоставляются с логическими индексами `ZDC #0..#6` по смещению блока в `DataFlash` (`0x1340 → ZDC #4 MAIN_GW`), что устраняет ложную ошибку `No populated ZDC blocks found` на шлюзах `3Q0907530G` SW `5304` (`013023`), где строки `BEM` и `MAIN_GW` идут в другом порядке.
  - В `can_flash_frf()` добавлена перехватка `FblEraseFailedError` (`71 01 FF 00 01`) с понятной диагностикой (код в блоке ещё не стёрт).
- **`17 Kombi VDD` и `17 FPK_E` — маршрутизация аналоговых приборок `MQB-A0`, контроль потока `0x1BFCA2EE` и авто-стирание при `status=4` ([issues #223](https://github.com/perkthefox/mqb_contitool/issues/223), [#233](https://github.com/perkthefox/mqb_contitool/issues/233), [#234](https://github.com/perkthefox/mqb_contitool/issues/234), [#235](https://github.com/perkthefox/mqb_contitool/issues/235)):**
  - Аналоговые приборные панели VDO `MQB-A0` (`2G0920740C`, `6F0920740A`, `920640..920960` на `EV_DashBoardVDDMQBA0`) теперь корректно направляются в модуль `17 Kombi VDD` вместо `FPK_E`.
  - После отправки потока кадров в `fpke_establish_level8()` проверяются ответы отказа `14 ED` / `14 EE` / `14 EF` на `0x1BFCA2EE` до чтения памяти (вместо неинформативного `7f2333`).
  - В `fpke_write_dflash_blocks_in_session()` при ответе `status == 4` (`PRGERR`, `FSTATR=0x00009000`) на нестираемом 64-байтном блоке автоматически выполняется повторная запись с `do_erase=True`.

### 🇬🇧 What's New in `2.3.0-rc17` (since `2.3.0-rc16`)
- **`13 ACC Radar` (MRR) — VNCI 6154A D-PDU RawMode reliability & pre-erase SRAM checksum gate ([issues #236](https://github.com/perkthefox/mqb_contitool/issues/236), [#238](https://github.com/perkthefox/mqb_contitool/issues/238), [#244](https://github.com/perkthefox/mqb_contitool/issues/244)):**
  - On D-PDU adapters (`VNCI 6154A` / `VAS 6154`), SRAM flash-driver uploads now use ACKed `XCP DOWNLOAD` + `BUILD_CHECKSUM` verification instead of un-ACKed 29-bit RawMode burst streaming.
  - `xcp_flash_write_sectors()` now verifies `BUILD_CHECKSUM` on all three SRAM flash-driver regions **before** arming `synch_slot` or erasing any Code Flash sector.
  - Extended `wait_rx` frame timeout in both SRAM stream drivers (`0x00200000 → 0x00A00000`, ~`1.2 s`), coalesced back-to-back buffered `0x77E READY` frames (`slcan`-safe), filtered stale `<100 ms` in-flight retries and late `FF 00` DTOs prior to batch 1, and added `1.5 ms` inter-frame pacing on D-PDU.
- **`13 ACC Radar` (MRR) — `NMH_Gateway` (`0x17F00010`) sub-bus wakeup, `S3Server` hold & `ch4` bridge discovery ([issues #242](https://github.com/perkthefox/mqb_contitool/issues/242), [#246](https://github.com/perkthefox/mqb_contitool/issues/246)):**
  - Added VW `NMH_Gateway` (`0x17F00010`) frames to `send_wake_pulse()` matching hardware FlexCAN RX mailboxes on `5Q0907572` / `3QF907561` radars, armed the radar's 5.0 s `S3Server` timer (`10 03` + `3E 00`) right before J533 enters its RAM bridge (and between sub-bus probes), and added `ch4` to automatic bridge sub-bus discovery (`ch2 → ch0 → ch1 → ch4 → ch5`).
  - Added `10 4F` fallback and clear bilingual diagnostics when early `EV_ACCMRRBoschVW372` firmware (`5Q0907572D` SW `0304`, [#242](https://github.com/perkthefox/mqb_contitool/issues/242)) rejects `DID 0x0902` (`NRC 0x31`), plus tuned `FBLv` recovery polling (`35 ms`) and gateway-latency guidance over native J533 routing ([#243](https://github.com/perkthefox/mqb_contitool/issues/243)).
- **`13 ACC Radar` (`5Q0907572P` / `3QF907561D` SW `0682`) — verified SHA-256 hashes & bench `B201200 (DATASET_MISMATCH)` explanation ([issue #237](https://github.com/perkthefox/mqb_contitool/issues/237)):**
  - Populated verified stock and CP-disabled `SHA-256` hashes for profile `0682` (`DB_10FLASHDATA_0682.bin`) and added a clear bilingual diagnostic note when `0x201000` (`B201200 DATASET_MISMATCH`) unmasks after CP/SWaP inhibition clears on a bench (persisted in `DFLASH0` `NvM` block `0x25` when parameterized without J533 `Systeminfo_01` / `Diagnose_01` vehicle variant signals).
- **`19 Gateway J533` — `DataFlash`-offset ZDC map matching on `SW 5304` (`ODX 013023`) & `FBL EraseMemory` diagnostics ([issues #241](https://github.com/perkthefox/mqb_contitool/issues/241), [#245](https://github.com/perkthefox/mqb_contitool/issues/245)):**
  - `parse_cflash_zdc_upload_map()` now maps CFlash ZDC descriptor rows to logical `ZDC #0..#6` indices by `DataFlash` offset (`0x1340 → ZDC #4 MAIN_GW`), fixing `No populated ZDC blocks found` on `3Q0907530G` SW `5304` (`013023`) where `BEM` and `MAIN_GW` rows are ordered differently.
  - Handled `FblEraseFailedError` (`71 01 FF 00 01`) in `can_flash_frf()` with a clear bilingual diagnostic message.
- **`17 Kombi VDD` & `17 FPK_E` — `MQB-A0` analog cluster routing, post-stream `0x1BFCA2EE` check & `status=4` erase retry ([issues #223](https://github.com/perkthefox/mqb_contitool/issues/223), [#233](https://github.com/perkthefox/mqb_contitool/issues/233), [#234](https://github.com/perkthefox/mqb_contitool/issues/234), [#235](https://github.com/perkthefox/mqb_contitool/issues/235)):**
  - Routed analog VDO `MQB-A0` clusters (`2G0920740C`, `6F0920740A`, `920640..920960` on `EV_DashBoardVDDMQBA0`) to `17 Kombi VDD` instead of `FPK_E`, surfaced `14 ED/EE/EF` stream rejections on `0x1BFCA2EE` immediately after the frame burst, and retried `status == 4` (`PRGERR`) non-erased 64-byte DFlash block writes with `do_erase=True`.

## 2.3.0-rc16 — 2026-12-03

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc16` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc16` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc16` (поверх `2.3.0-rc15`)
- **`13 ACC Radar` (MRR) — безопасное пассивное завершение прерванного SRAM-драйвера перед очисткой XCP ([PR #232](https://github.com/perkthefox/mqb_contitool/pull/232)):**
  - При обрыве потоковой загрузки драйвера в SRAM (`_stream_on_ready`) блок очистки `finally:` теперь сначала пассивно дожидается выхода активного SRAM-драйвера и ответа `XCP 0xFF/0xFE` (`_quiesce_aborted_sram_stream`, до `6 с`), прежде чем отправлять `SET_MTA (0xF6)` и восстанавливать SRAM. Это исключает ситуацию, когда активный драйвер в ЭБУ принимал кадр очистки `SET_MTA` за полезные данные, сбрасывал таймер `wait_rx` и ломал восстановление SRAM.
  - Дополнительное усиление: флаг `_stream_left_ecu_active` выставляется строго после отправки `XCP SYNCH (FC 00)`, при отвале адаптера (`bus.spent`) ожидание завершается мгновенно без 6-секундной паузы, а шаги очистки в `cleanup_steps` также защищены при отмене/прерывании (`BaseException`).
- **`13 ACC Radar` (MRR) — захват стартового окна загрузчика `FBLv` в режиме восстановления (`recovery_mode=True`):**
  - В `can_mrr_flash_frf(..., recovery_mode=True)` добавлен `_enter_mrr_fblv_recovery_session()`: вместо 10-секундного чтения паспорта выполняется короткая проба `F187` (`0.5 с`), после чего запускается частый опрос `0x757: 02 10 02` (интервал ~`15 мс`, до `30 с`) с корректной обработкой `7F 10 78` (`responsePending`) и очисткой дубликатов `50 02` перед `27 11/12`. Это позволяет поймать короткое стартовое окно `FBLv` при подаче питания `+12 В` и поднять штатным `.frf` даже радар, попавший в бутлуп после обрыва записи.
- **Актуализация технической документации `docs/` (RU + EN):**
  - Обновлена и дополнена полная инженерная документация в `docs/` (19 файлов на русском и английском): общая архитектура, адаптеры и RAM-мост `19 J533`, `17 FPK_E / Virtual Cockpit`, `17 Kombi VDD`, `09 BCM / J519`, `13 ACC Radar (MRR)` и `2B ELV / J764`.

### 🇬🇧 What's New in `2.3.0-rc16` (since `2.3.0-rc15`)
- **`13 ACC Radar` (MRR) — passively quiesce aborted SRAM stream driver before XCP cleanup ([PR #232](https://github.com/perkthefox/mqb_contitool/pull/232)):**
  - When an SRAM stream upload (`_stream_on_ready`) aborts while the ECU driver is still executing, `finally:` cleanup now passively awaits the XCP `0xFF/0xFE` exit DTO (`_quiesce_aborted_sram_stream`, up to `6 s`) before issuing `SET_MTA (0xF6)` to restore SRAM, preventing `SET_MTA` frames from being consumed as stream payload and breaking cleanup.
  - Follow-up hardening: `_stream_left_ecu_active` is only armed after sending `XCP SYNCH (FC 00)`, `_quiesce_aborted_sram_stream()` exits immediately on `bus.spent`, and `cleanup_steps` also quiesce active streams on `BaseException`.
- **`13 ACC Radar` (MRR) — rapid `FBLv` boot-window `10 02` recovery (`recovery_mode=True`):**
  - Added `_enter_mrr_fblv_recovery_session()` to `can_mrr_flash_frf(..., recovery_mode=True)`: skips multi-second passport polling after a fast `0.5 s` `F187` probe and polls `0x757: 02 10 02` rapidly (`~15 ms` cadence, up to `30 s`), properly waiting on `7F 10 78` (`responsePending`) and draining duplicate `50 02` responses before `27 11/12`. This reliably catches the brief power-on `FBLv` window on boot-looping radars so they can be recovered with a stock `.frf`.
- **Technical documentation refresh (`docs/`, RU + EN):**
  - Added and updated full bilingual engineering docs across `docs/` (19 files covering architecture/transports/`J533` RAM-bridge, `17 FPK_E`, `17 Kombi VDD`, `09 BCM`, `13 ACC Radar`, and `2B ELV`).

### 🙏 Благодарности / Special Thanks
- **[@HKWOORKS](https://github.com/HKWOORKS)** — за срочный PR [#232](https://github.com/perkthefox/mqb_contitool/pull/232) с фиксом пассивного завершения прерванного SRAM-драйвера `13 ACC Radar` и детальный разбор проблемы / for the urgent PR #232 fix passively quiescing aborted SRAM stream drivers on `13 ACC Radar` and thorough root-cause analysis.

## 2.3.0-rc15 — 2026-12-03

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc15` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc15` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc15` (поверх `2.3.0-rc14`)
- **`13 ACC Radar` Gen 2 (`MPC5675K`: `0682`, `X720`, `0771`, `0780`) — устранена ошибка `READY mismatch: got (0x4006022C, …)` ([issues #225](https://github.com/perkthefox/mqb_contitool/issues/225), [#230](https://github.com/perkthefox/mqb_contitool/issues/230)) и стабилизирована прошивка ([PR #221](https://github.com/perkthefox/mqb_contitool/pull/221), [issues #216](https://github.com/perkthefox/mqb_contitool/issues/216), [#220](https://github.com/perkthefox/mqb_contitool/issues/220)):**
  - Исправлена ошибка PowerPC EABI в `mrr_build_fast_write_ram_driver()`: регистр `r6` (`dst_addr`) ранее сохранялся в слот возврата вызываемой функции `[r1 + 0x04]`, который немедленно затирался адресом возврата `0x4006022C` при первом же вызове `bl sbc_wd_poll` — при любом USB-UART джиттере на повторе пакета драйвер возвращал `READY (0x4006022C, …)`. Кадр стека увеличен `0x30 → 0x40`, сохранение `r6` перенесено в `[r1 + 0x10]`, увеличен таймаут ожидания кадра `wait_rx` (`0x00080000 → 0x00200000`).
  - Включена стабилизация прошивки Gen 2 и сброса счётчика CP (`AuthSuccess` с явным `trigger=0`, защищённое восстановление всех SRAM-состояний в `finally`, корректная обработка `restore_stock=True` при `0x03DE == 0`, обрыв опроса при `bus.spent`).
- **`13 ACC Radar` — многократное ускорение чтения и верификации прошивки (вместо ~15–20 минут):**
  - Включено быстрое чтение `0x77E` (`fast_read_ram_driver`, ~25 KiB/s) на Gen 2 (`TLB1[0x04]`) с автоматическим откатом на `SHORT_UPLOAD` на первом чанке при недоступности `0x77E` (только после успешного восстановления SRAM).
  - Драйвер быстрого чтения размещён по отдельному адресу (`0x40061800` Gen 2 / `0x40038800` Gen 1), чтобы исключить попадание устаревших строк Harvard L1 I-cache MPC5674K/5675K при последующей загрузке `fast_write_ram_driver`, а в SRAM-дампах аккуратно восстанавливаются пре-хуковые байты (`synch_slot`, `ctrl_addr`, `drv_addr`).
  - При недоступности быстрого чтения (`VAS 6154` / `D-PDU` или fallback) пост-верификация прошитых секторов выполняется через `XCP BUILD_CHECKSUM` (блоки по 1 KiB) + точечное чтение изменённых байт (`SHORT_UPLOAD`), вместо многоминутного побайтового чтения целых секторов.
- **`13 ACC Radar` Gen 2 — исправление отчёта `DID 0x3C00` для `0682`, `X720`, `0771` ([PR #226](https://github.com/perkthefox/mqb_contitool/pull/226)):**
  - Исправлены адреса всех трёх колбэков `DID 0x3C00` (`cond_pa`, `len_pa`, `data_pa`) для `0682`, `X720` и `0771` (в `rc14` стабы попадали в `DID 0x3C01`).
  - Добавлено автоматическое обнаружение и лечение радаров, прошитых `rc14` (`legacy_3c01_detected` → статус `partial`, при повторной активации или откате все три колбэка `0x3C01` возвращаются в сток в отдельном списке `legacy_healed` с сохранением каноничных `22` точек).
- **`13 ACC Radar` VW372 (`5Q0 907 572 D/K`, ПО `0304` и др., [issues #218](https://github.com/perkthefox/mqb_contitool/issues/218), [#229](https://github.com/perkthefox/mqb_contitool/issues/229)):**
  - Исправлено сопоставление ASAM/ODX (`EV_ACCMRRBOSCHVW372` и `EV_ACCBOSCHVW372`) для выбора логина `20976` вместо `24085` при активации `XcpGate` (`DID 0x0902 = 0x08`) и блокировка лишней попытки `10 4F`, предотвращающая `NRC 0x35/0x36/0x37`.
- **`CAN Hacker`, `17 FPK_E / AID` и `19 J533` RAM-мост ([PR #210](https://github.com/perkthefox/mqb_contitool/pull/210), [PR #226](https://github.com/perkthefox/mqb_contitool/pull/226), [issues #191](https://github.com/perkthefox/mqb_contitool/issues/191), [#212](https://github.com/perkthefox/mqb_contitool/issues/212), [#222](https://github.com/perkthefox/mqb_contitool/issues/222)):**
  - **CAN Hacker:** корректный разбор короткого заголовка `BUS_ERROR` (`dsize == 4`), строгий парсинг `CMD_NOP` (`00 00 00 00`) и валидация `CMD_MESSAGE` (`20..84` Б), очистка базового ресурса при сбое открытия порта, 3-кратный повтор идемпотентной команды включения терминатора `CHANNEL_CONFIG` в `set_terminator()`.
  - **`19 J533` RAM-мост:** добавлена задержка стабилизации трансиверов (`WAIT_TRCV_SETTLE`) в RH850-апплете моста и корректный импульс пробуждения `0x3C0` с валидным `CRC8H2F` + `0x1B000010` NM.
  - **`17 FPK_E / AID`:** единый потокобезопасный счётчик `KL15` с валидным `CRC8H2F` (включая `set_kl15(False)`), учёт `via_gateway` при пробуждении `10 03` и остановка keepalive при `bus.spent`.
- **`09 BCM` — автоматическое сохранение полных отчётов сессии и усиление приватности ([issue #215](https://github.com/perkthefox/mqb_contitool/issues/215)):**
  - Все чтения `09 BCM` автоматически и атомарно (`os.replace`) сохраняют `bcm_report.txt` и `bcm_report.json` в `<out_root>/<PN>_<FAZIT>/dumps/...` с полным нескрытым `K_ffb` (32 hex), `IKA`, `GFA`, статусом CP (`0x03DE`, `0x0440`) и всеми FFB KeyID (`BE/LE`, счётчики, `Sync`, `Status`), сохраняя маскировку в консольных логах. Добавлены `--output-dir` в CLI `bcm`, сохранение частичного отчёта при сбое после `2E 00BE`, санитизация путей (включая зарезервированные имена Windows) и устойчивость к `OSError`.
  - **Приватность Problem Report:** файлы `bcm_report.txt` и `bcm_report.json` добавлены в список секретных файлов (никогда не попадают в архив проблемы при `dumps=None`), а `mask_ids()` расширен на `active_ika_hex`, `new_gfa_hex`, `pdu_80_01_hex`, `pdu_80_02_hex` и формат `IKA (<32 hex>)`.

### 🇬🇧 What's New in `2.3.0-rc15` (since `2.3.0-rc14`)
- **`13 ACC Radar` Gen 2 (`MPC5675K`: `0682`, `X720`, `0771`, `0780`) — fixed `READY mismatch: got (0x4006022C, …)` ([issues #225](https://github.com/perkthefox/mqb_contitool/issues/225), [#230](https://github.com/perkthefox/mqb_contitool/issues/230)) and hardened Gen 2 flashing ([PR #221](https://github.com/perkthefox/mqb_contitool/pull/221), [issues #216](https://github.com/perkthefox/mqb_contitool/issues/216), [#220](https://github.com/perkthefox/mqb_contitool/issues/220)):**
  - Fixed a PowerPC EABI stack-frame bug in `mrr_build_fast_write_ram_driver()`: `r6` (`dst_addr`) was saved in the callee LR save slot `[r1 + 0x04]` and immediately overwritten with return address `0x4006022C` by `bl sbc_wd_poll`, causing any USB-UART jitter retry to emit `READY (0x4006022C, …)`. Expanded stack frame `0x30 → 0x40`, moved saved `r6` to `[r1 + 0x10]`, and raised `wait_rx` per-frame timeout (`0x00080000 → 0x00200000`).
  - Stabilized Gen 2 flashing and live CP counter reset (`AuthSuccess` with explicit `trigger=0`, independent guarded `finally` SRAM restores, `restore_stock=True` handling when `0x03DE == 0`, immediate abort on `bus.spent`).
- **`13 ACC Radar` — major readout and post-flash verification speedup (cutting ~15–20 min jobs dramatically):**
  - Enabled `0x77E` fast-read (`fast_read_ram_driver`, ~25 KiB/s) on Gen 2 (`TLB1[0x04]`) with automatic first-chunk fallback to `SHORT_UPLOAD` when `0x77E` is unavailable (only when SRAM cleanup succeeds).
  - Placed `fast_read_ram_driver` at a disjoint SRAM address (`0x40061800` Gen 2 / `0x40038800` Gen 1) to prevent stale MPC5674K/5675K Harvard L1 I-cache lines when `fast_write_ram_driver` is uploaded next, and spliced pre-hook SRAM bytes (`synch_slot`, `ctrl_addr`, `drv_addr`) cleanly back into dumps.
  - Switched post-flash verification to `XCP BUILD_CHECKSUM` (1 KiB blocks) + changed-byte `SHORT_UPLOAD` spot-readback whenever fast-read is unavailable (`VAS 6154` / `D-PDU` or fallback).
- **`13 ACC Radar` Gen 2 — fixed `DID 0x3C00` reporting callbacks for `0682`, `X720`, `0771` ([PR #226](https://github.com/perkthefox/mqb_contitool/pull/226)):**
  - Corrected all three `DID 0x3C00` callbacks (`cond_pa`, `len_pa`, `data_pa`) for `0682`, `X720`, and `0771` (`rc14` wrote stubs into `DID 0x3C01`).
  - Added automatic detection and healing of radars flashed with `rc14` (`legacy_3c01_detected` → `partial` state; re-activating or restoring stock reverts all three `0x3C01` callbacks to stock under a separate `legacy_healed` list while keeping canonical `total_points == 22`).
- **`13 ACC Radar` VW372 (`5Q0 907 572 D/K`, SW `0304`, etc., [issues #218](https://github.com/perkthefox/mqb_contitool/issues/218), [#229](https://github.com/perkthefox/mqb_contitool/issues/229)):**
  - Fixed ASAM/ODX matching (`EV_ACCMRRBOSCHVW372` and `EV_ACCBOSCHVW372`) to select Login `20976` instead of `24085` for `XcpGate` (`DID 0x0902 = 0x08`) and blocked unnecessary `10 4F` fallback attempts that burned SecurityAccess retries (`NRC 0x35/0x36/0x37`).
- **`CAN Hacker`, `17 FPK_E / AID` & `19 J533` RAM-Bridge ([PR #210](https://github.com/perkthefox/mqb_contitool/pull/210), [PR #226](https://github.com/perkthefox/mqb_contitool/pull/226), [issues #191](https://github.com/perkthefox/mqb_contitool/issues/191), [#212](https://github.com/perkthefox/mqb_contitool/issues/212), [#222](https://github.com/perkthefox/mqb_contitool/issues/222)):**
  - **CAN Hacker:** fixed short-header `BUS_ERROR` parsing (`dsize == 4`), strict `CMD_NOP` (`00 00 00 00`) & `CMD_MESSAGE` (`20..84` B) framing, proper base cleanup on serial open failure, and 3-attempt retry on idempotent `CHANNEL_CONFIG` in `set_terminator()`.
  - **`19 J533` RAM-Bridge:** added transceiver settle delay (`WAIT_TRCV_SETTLE`) in the RH850 bridge applet and valid `CRC8H2F` rolling `0x3C0` + `0x1B000010` NM wake pulses.
  - **`17 FPK_E / AID`:** shared thread-safe `KL15` counter with valid `CRC8H2F` (including `set_kl15(False)`), `via_gateway` wake retry guard, and immediate keepalive exit on `bus.spent`.
- **`09 BCM` — automatic full session report logging & privacy hardening ([issue #215](https://github.com/perkthefox/mqb_contitool/issues/215)):**
  - All `09 BCM` operations now atomically (`os.replace`) write `bcm_report.txt` and `bcm_report.json` under `<out_root>/<PN>_<FAZIT>/dumps/...` with full unmasked `K_ffb` (32 hex), `IKA`, `GFA`, CP status (`0x03DE`, `0x0440`), and all FFB KeyIDs (`BE/LE`, counters, `Sync`, `Status`) while keeping console logs masked. Added CLI `--output-dir`, partial report persistence on failure after `2E 00BE`, safe path sanitization (including Windows reserved names), and `OSError` resilience.
  - **Problem Report privacy:** excluded `bcm_report.txt` and `bcm_report.json` from Problem Report ZIPs when `dumps=None`, and expanded `mask_ids()` for `active_ika_hex`, `new_gfa_hex`, `pdu_80_01_hex`, `pdu_80_02_hex`, and `IKA (<32 hex>)`.

### 🙏 Благодарности / Special Thanks
Огромное спасибо всем, кто помогал с кодом, тестами на реальных блоках, логами и баг-репортами для этого релиза / Huge thanks to everyone who contributed code, real-hardware tests, logs, and bug reports for this release:
- **[@zakklmv](https://github.com/zakklmv)** — за пул-реквесты [#210](https://github.com/perkthefox/mqb_contitool/pull/210), [#221](https://github.com/perkthefox/mqb_contitool/pull/221), [#226](https://github.com/perkthefox/mqb_contitool/pull/226) и стендовую отладку `CAN Hacker` и `5Q0907572P (0682)` / for PRs #210, #221, #226 and bench testing on `CAN Hacker` & `5Q0907572P (0682)`
- **[@sanja8323](https://github.com/sanja8323)** ([#225](https://github.com/perkthefox/mqb_contitool/issues/225)) и **[@HKWOORKS](https://github.com/HKWOORKS)** ([#230](https://github.com/perkthefox/mqb_contitool/issues/230)) — за детальные отчёты, позволившие поймать баг `0x4006022C` в RAM-драйвере Gen 2 / for detailed logs that nailed the `0x4006022C` Gen 2 RAM driver bug
- **[@alvigde-ui](https://github.com/alvigde-ui)** ([#191](https://github.com/perkthefox/mqb_contitool/issues/191), [#216](https://github.com/perkthefox/mqb_contitool/issues/216), [#218](https://github.com/perkthefox/mqb_contitool/issues/218)), **[@mirekdusak-sketch](https://github.com/mirekdusak-sketch)** ([#220](https://github.com/perkthefox/mqb_contitool/issues/220)) и **[@anarezhnev-droid](https://github.com/anarezhnev-droid)** ([#229](https://github.com/perkthefox/mqb_contitool/issues/229)) — за отчёты по `13 ACC Radar` (Gen 2 flash & VW372 Login `20976`) и `FPK_E`
- **[@UncleStark](https://github.com/UncleStark)** ([#222](https://github.com/perkthefox/mqb_contitool/issues/222)) и **[@rostifaner](https://github.com/rostifaner)** ([#212](https://github.com/perkthefox/mqb_contitool/issues/212)) — за логи работы через RAM-мост `19 J533`
- **[@Cloudmania4](https://github.com/Cloudmania4)** ([#215](https://github.com/perkthefox/mqb_contitool/issues/215)) — за идею и требования к полному автоматическому логированию `09 BCM`

## 2.3.0-rc14 — 2026-12-03

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc14` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc14` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc14` (поверх `2.3.0-rc13`)
- **`13 ACC Radar` Gen 2 (`MPC5675K`: `0682`, `X720`, `0771`, `0780`, [issues #201](https://github.com/perkthefox/mqb_contitool/issues/201), [#202](https://github.com/perkthefox/mqb_contitool/issues/202), [#209](https://github.com/perkthefox/mqb_contitool/issues/209), [#211](https://github.com/perkthefox/mqb_contitool/issues/211)) — устранена корневая причина перезагрузки ЭБУ (таймаута `XCP DTO` на `f006…`) при загрузке RAM-драйвера прошивки:**
  - Прежняя рабочая область Gen 2 в `TLB1[0x15]` (`0x40057000`, `0x40057100`, `0x40058000`, `0x4005A800`) перекрывала активный 40-элементный массив радарных треков в SRAM (`0x40053410..0x4005FE8B`), и перезапись указателя под-объекта элемента (`+0x34C`, маркер `0x80000000`) вызывала мгновенное исключение и сброс радара по CAN при любом адаптере (`SLCAN`, `CANable`, `CAN Hacker`, `VAS 6154A`).
  - Рабочая область всех профилей Gen 2 перенесена в проверенную свободную 8-КиБ страницу **`TLB1[0x04]` (`0x40060000..0x40061FFF`, `tsz=0x03`, нулевые ссылки в прошивках `0682 / X720 / 0771 / 0780`)**: блок управления `0x40060000`, драйвер быстрой записи `0x40060100`, буфер 64-байтного батча `0x40060700` (параметризованный `stage_buffer_addr` вместо `0x40058000`), драйвер прошивки сектора `0x40060800`, маркер MMU-хука `0x40068C08` (внутри неиспользуемой `TLB1[0x08]`).
  - В `xcp_flash_write_sectors()` изменён порядок загрузки и восстановления буферов в SRAM: `flash_drv_low` (`0x4007C000`) теперь записывается последним непосредственно перед запуском драйвера сектора и восстанавливается первым в блоке `finally`, сокращая окно перекрытия области KS/NvM.

### 🇬🇧 What's New in `2.3.0-rc14` (since `2.3.0-rc13`)
- **`13 ACC Radar` Gen 2 (`MPC5675K`: `0682`, `X720`, `0771`, `0780`, [issues #201](https://github.com/perkthefox/mqb_contitool/issues/201), [#202](https://github.com/perkthefox/mqb_contitool/issues/202), [#209](https://github.com/perkthefox/mqb_contitool/issues/209), [#211](https://github.com/perkthefox/mqb_contitool/issues/211)) — fixed the root cause of ECU resets (`Timed out waiting for XCP DTO` on `f006…`) during flash RAM driver upload:**
  - The previous Gen 2 workspace in `TLB1[0x15]` (`0x40057000`, `0x40057100`, `0x40058000`, `0x4005A800`) overlapped the live 40-element radar track array in SRAM (`0x40053410..0x4005FE8B`); overwriting an element's `+0x34C` sub-object pointer (`0x80000000` sentinel) triggered an immediate exception and ECU reboot across all adapter types (`SLCAN`, `CANable`, `CAN Hacker`, `VAS 6154A`).
  - Relocated all Gen 2 profiles into the verified unused 8 KiB **`TLB1[0x04]` (`0x40060000..0x40061FFF`, `tsz=0x03`, zero code/data references across `0682 / X720 / 0771 / 0780`)**: control block `0x40060000`, fast-write RAM driver `0x40060100`, parameterized 64-byte staging buffer `0x40060700` (replacing `0x40058000`), flash sector driver `0x40060800`, and MMU hook sentinel `0x40068C08` (inside unused `TLB1[0x08]`).
  - Reordered SRAM upload/restore in `xcp_flash_write_sectors()` so `flash_drv_low` (`0x4007C000`) is written last immediately before launching the sector driver and restored first in `finally`, minimizing the KS/NvM SRAM overlap window.

## 2.3.0-rc13 — 2026-12-02

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc13` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc13` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc13` (поверх `2.3.0-rc12`)
- **`2B ELV / J764` (`3Q0 905 861`, ПО `0032`) — чтение 2-байтного партнёрского `IDp` (MAC ELV) по CAN (`WFS5 0x01B 'casc' → 0x01A Type 3`) на блоках с нестандартным `seed10` (`37/47 CRC`):**
  - Добавлена функция `can_elv_read_idp()` и внутренний протокол `_recover_idp_via_wfs5_casc()` с обязательной проверкой по двум независимым случайным челленджам (`R1 != R2`, вероятность ложного срабатывания `2^-48`), работающий как на прямом Komfort CAN, так и через RAM-мост `J533` (`ch0`), включая адаптеры `VAS 6154 / VNCI 6154A` (пара `(0x01B, 0x01A)` добавлена в `PRIME_PAIRS` D-PDU).
  - **Режим без записи (read-only):** если в `can_elv_read_dflash()` (или GUI при открытой панели `17 FPK_E / Kombi`) известен `IDac` приборной панели, привязанной к ELV, программа автоматически считывает и подтверждает `IDp` + `IDac` по `0x01B/0x01A` при закрытом ригеле (`0x5A`) с нулём записей в ЭБУ и нулём счётчиков ошибок, сохраняя `wfs5_idp_recovery` в `elv_report.json`.
  - **Режим для неизвестного `IDac` / сброшенной привязки (`0x00`):** в `can_elv_read_idp(..., allow_reset_idac=True)` перед любым сбросом `2E 02E1` выполняется read-only preflight `0x01B` (гарантирует отмену до записей при открытом ригеле `0xC3` или отсутствии связи), затем выполняется 2-шаговое обучение + проверочный челлендж и автоматический возврат `IDac` в автообучение (`0x00`) в блоке `finally`.
  - В `can_elv_adapt()` и `can_elv_reset_idac()` на блоках `37/47` с закрытым ригелем (`0x5A`) добавлено автоматическое считывание `IDp` по `0x01B/0x01A` с сохранением состояния `IDac = 0x00`.
  - **GUI и CLI:** добавлены диалог `ElvReadIdpDialog` и кнопка **«Считать IDp…»** на экране `2B ELV`, отображение подтверждённого `IDp` (`2 B · WFS5`, сводка в боковой панели, сравнение с `17 FPK_E` и сохранение при открытии `elv_report.json`), а также CLI-команда `contitool elv read-idp` и флаги `--cluster-idac` / `--reset-idac`.
- **`13 ACC Radar` (`5Q0 907 572 R` ПО `0771`, [issue #202](https://github.com/perkthefox/mqb_contitool/issues/202) & `5Q0 907 572 K`):**
  - В `xcp_write_ram_unchecked()` / `xcp_write_ram()` добавлены безопасные повторы (`retries=3`) с очисткой приёмной очереди и обязательной ресинхронизацией адреса `XCP SET_MTA (0xF6)` перед повтором `XCP DOWNLOAD (0xF0)` — устраняет обрыв загрузки RAM-драйвера при единичных потерях/задержках XCP DTO без сдвига MTA.
  - В `xcp_configure_sram_exec()` добавлено сохранение и немедленное восстановление `xcp_r3_arg_state` в блоке `finally` (одновременно с восстановлением указателя и маркера `TLB1[0x15]`) как при успешном выполнении, так и при таймауте `XCP SYNCH (0xFC)`.
  - В `mrr_support_info()` добавлен префикс ASAM/ODX `EV_ACCMRRBoschVW372` (фикс классификации радаров Bosch `5Q0 907 572 K` для XCP-чтения и диагностики).
- **`17 Kombi VDD` (`5E0 920 861 B`, Škoda Octavia III, ПО `2210`):**
  - Добавлен подтверждённый профиль `SW 2210` (`0xFEDD2878` / `0xFEDC8B0C` / `nvm_block_delta=-1`) и таблица `EEL_KOMBI_2210_IDS` (`130` блоков, `8 321` Б).
  - Добавлена поддержка 64 КБ формата дампов программатора V850 (`4 Б` данные + `4 Б` статус-маска пустых слов) и разбор заголовков `EEL T05` со счётчиком стираний в `hdr[5]` (`is_kombi_dflash`, `normalize_kombi_dflash_input`, `unpack_kombi_physical_dflash`).
- **`09 BCM` — обработка `7F 80 02 35` (`NRC 0x35 invalidKey`) при адаптации радиоключей FFB:**
  - При несовпадении переданного GFA с фактическим GFA внутри `09 BCM` функция `can_bcm_adapt_ffb()` автоматически считывает реальный GFA из BCM по XCP и повторяет `80 01 + 80 02` (`gfa_source="bcm_xcp_fallback"`), а если авточтение невозможно — выводит понятную двуязычную ошибку с причиной и рекомендациями.
  - В GUI (`BcmScreen`) ключ GFA открытой панели `17` больше не подставляется автоматически в поле GFA `09 BCM`, если в BCM активна защита компонентов (`cp_active`).
- **`17 FPK_E / AID` ([issue #196](https://github.com/perkthefox/mqb_contitool/issues/196)):**
  - Исправлены подписи `target_label` профилей `5400` (`83A920700D`) и `4320` (`83A920700B / 83A920800B`).

### 🇬🇧 What's New in `2.3.0-rc13` (since `2.3.0-rc12`)
- **`2B ELV / J764` (`3Q0 905 861`, SW `0032`) — recover 2-byte partner `IDp` (ELV MAC) over CAN (`WFS5 0x01B 'casc' → 0x01A Type 3`) on custom-`seed10` (`37/47 CRC`) units:**
  - Added `can_elv_read_idp()` and `_recover_idp_via_wfs5_casc()` requiring two independent random challenges (`R1 != R2`, `2^-48` false-positive bound), supporting both direct Komfort CAN and `J533 RAM-bridge ch0`, including `VAS 6154 / VNCI 6154A` primed D-PDU adapters (`(0x01B, 0x01A)` registered in `dpdu.PRIME_PAIRS`).
  - **Strictly read-only mode:** when `cluster_idac` is supplied to `can_elv_read_dflash()` (or an open `17 FPK_E / Kombi` cluster is present in GUI), ContiTool automatically recovers and verifies `IDp` + `IDac` via `0x01B/0x01A` while the steering bolt is locked (`0x5A`) with zero ECU writes and zero error counters, persisting `wfs5_idp_recovery` in `elv_report.json`.
  - **Unknown `IDac` / unlearned (`0x00`) mode:** `can_elv_read_idp(..., allow_reset_idac=True)` performs a read-only `0x01B` preflight before any `2E 02E1` reset (aborting before writes if the bolt is unlocked `0xC3` or unreachable), runs the 2-step learn + confirmation challenge, and restores `IDac` back to auto-learn (`0x00`) in `finally`.
  - `can_elv_adapt()` and `can_elv_reset_idac()` automatically recover and return `idp_hex` on `37/47` locked (`0x5A`) units while leaving `IDac = 0x00`.
  - **GUI & CLI:** added `ElvReadIdpDialog` and **“Read IDp…”** action on the `2B ELV` screen, `2 B · WFS5` badge/ledger/cluster comparison and `elv_report.json` reload support, plus `contitool elv read-idp` and `--cluster-idac` / `--reset-idac` flags.
- **`13 ACC Radar` (`5Q0 907 572 R` SW `0771`, [issue #202](https://github.com/perkthefox/mqb_contitool/issues/202) & `5Q0 907 572 K`):**
  - Added safe timeout retries (`retries=3`) with RX drain and mandatory `XCP SET_MTA (0xF6)` resynchronization in `xcp_write_ram_unchecked()` / `xcp_write_ram()` so a single dropped or delayed `XCP DOWNLOAD (0xF0)` DTO ACK never aborts RAM driver upload or shifts MTA.
  - Updated `xcp_configure_sram_exec()` to save and immediately restore `xcp_r3_arg_state` inside `finally` (alongside the `TLB1[0x15]` pointer and sentinel) on both success and `XCP SYNCH (0xFC)` timeout.
  - Added ASAM/ODX prefix `EV_ACCMRRBoschVW372` to `mrr_support_info()` so Bosch `5Q0 907 572 K` radars are classified as Bosch MRR for XCP reads and diagnostics.
- **`17 Kombi VDD` (`5E0 920 861 B`, Škoda Octavia III, SW `2210`):**
  - Added verified SW `2210` profile (`0xFEDD2878` / `0xFEDC8B0C` / `nvm_block_delta=-1`) and `EEL_KOMBI_2210_IDS` (`130` blocks, `8,321` B).
  - Added 64 KiB V850 programmer interleaved dump support (`4 B` data + `4 B` blank-flag mask) and `EEL T05` virtual-block header parsing with erase counter in `hdr[5]` (`is_kombi_dflash`, `normalize_kombi_dflash_input`, `unpack_kombi_physical_dflash`).
- **`09 BCM` — `7F 80 02 35` (`NRC 0x35 invalidKey`) handling during FFB key adaptation:**
  - When a provided GFA key mismatches `09 BCM`'s stored GFA, `can_bcm_adapt_ffb()` now automatically reads the actual GFA from `09 BCM` via XCP and retries `80 01 + 80 02` (`gfa_source="bcm_xcp_fallback"`), or raises an actionable bilingual error if XCP fallback is unavailable.
  - GUI (`BcmScreen`) no longer auto-fills cluster `17`'s GFA into the `09 BCM` GFA field while Component Protection (`cp_active`) is active on the BCM.
- **`17 FPK_E / AID` ([issue #196](https://github.com/perkthefox/mqb_contitool/issues/196)):**
  - Corrected `target_label` metadata for profiles `5400` (`83A920700D`) and `4320` (`83A920700B / 83A920800B`).

## 2.3.0-rc12 — 2026-12-02

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc12` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc12` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc12` (поверх `2.3.0-rc11`)
- **`2B ELV / J764` (`3Q0 905 861`, ПО `0032`) — автоматическое чтение `K_5` в окне инициализации после `UDS 11 02` (`KeyOffOnReset`) на блоках с нестандартным `seed10` (`37/47 CRC`):**
  - В `_try_recover_block34_from_ram()` добавлен 2-й этап после пассивной проверки `0xFFFFD4D5 / 0xFFFFD53D / 0xFFFFD5A5`: на блоках `SW 0032`, где рабочий буфер EEH Copy 0 (`0xFFFFD4D5`) в покое уже перезаписан Блоком 33, ContiTool выполняет штатный `UDS 11 02` (`KeyOffOnReset`, работает без SecurityAccess и при закрытом ригеле `0x5A`, при условии `RPM = 0, Speed = 0`) и читает 3 перекрывающихся 8-байтных фрагмента (`0xFFFFD4E5`, `0xFFFFD4EC`, `0xFFFFD4F3`) в окне инициализации EEH до перезаписи Блоком 33.
  - Работает как на быстрых USB CAN-адаптерах (все 3 фрагмента за 1 сброс), так и на медленных каналах (`VAS 6154` / `J533 RAM-мост`, 1–3 сброса с фильтрацией запоздалых дублей и немедленной остановкой при NRC вроде `0x81`).
  - Собранный ключ `K_5` принимается только после криптографической проверки живой подписью `22 02F9` (`AES-128` MAC). Подробная диагностика (`ram_recovery_diag`) сохраняется в `elv_report.json`.
- **`2B ELV / J764` — поддержка PFLASH (`0x0003FC00..0x0003FFFF`) для расчёта индивидуального `seed10` и полной расшифровки `47/47`:**
  - В `core/elv.py` добавлены `elv_is_pflash_bytes()` и `elv_extract_seed10_from_pflash()` (точная формула `FUN_ram_00018304` для полного 256 КБ PFLASH или 1 КБ сектора `0x3FC00..0x3FFFF`).
  - В GUI ELV добавлена кнопка **«Загрузить PFLASH…»** (в шапке и в баннере `37/47`), а также автоматический подхват парного PFLASH из той же папки при открытии DFLASH / отчёта; выбранный `seed10` автоматически передаётся в офлайн- и онлайн-операции.
  - В CLI добавлены флаги `--pflash` и `--seed10` для команд `elv inspect`, `virginize-dflash`, `adapt-dflash`, `read-dflash`, `adapt`, `virginize` и `reset-idac`.
- **`2B ELV / J764` — исправление записи при `37/47` и живой счётчик `22 1108`:**
  - В `_backup_and_resolve_current_k5()` исправлен отказ при `37/47`: если все 37 открытых блоков целостны, явно указанный `current_k5` больше не блокируется на этапе бэкапа (подтверждается по `22 02F9` перед записью), а при пустом `current_k5` автоматически запускается восстановление `K_5` через `11 02`. При повреждении открытых блоков сохраняется строгий fail-closed отказ.
  - В `ELV_STATUS_DIDS` и `elv_decode_status_dids()` добавлено чтение живого UDS DID `0x1108` (`virgin_opens_left`), благодаря чему остаток пробных открытий отображается в GUI даже при нерасшифрованном Блоке 2 (`37/47`).

### 🇬🇧 What's New in `2.3.0-rc12` (since `2.3.0-rc11`)
- **`2B ELV / J764` (`3Q0 905 861`, SW `0032`) — automatic `K_5` recovery during the post-`UDS 11 02` (`KeyOffOnReset`) startup window on custom-`seed10` (`37/47 CRC`) units:**
  - Extended `_try_recover_block34_from_ram()` with Stage 2 after the passive `0xFFFFD4D5 / 0xFFFFD53D / 0xFFFFD5A5` check: on SW `0032` units where the resting EEH Copy 0 buffer (`0xFFFFD4D5`) has already been overwritten by Block 33, ContiTool issues standard `UDS 11 02` (`KeyOffOnReset`, allowed without SecurityAccess even with the steering bolt locked `0x5A`, provided `RPM = 0, Speed = 0`) and captures 3 overlapping 8-byte chunks (`0xFFFFD4E5`, `0xFFFFD4EC`, `0xFFFFD4F3`) during the EEH startup window before Block 33 overwrites it.
  - Works on both fast USB CAN adapters (all 3 chunks in 1 reset) and higher-latency links (`VAS 6154` / `J533 RAM-bridge`, 1–3 resets with duplicate-reply filtering and immediate abort on NRC such as `0x81`).
  - Assembled `K_5` is accepted only after live `22 02F9` (`AES-128` MAC) verification. Structured diagnostics (`ram_recovery_diag`) are recorded in `elv_report.json`.
- **`2B ELV / J764` — PFLASH (`0x0003FC00..0x0003FFFF`) `seed10` derivation for full `47/47` decryption:**
  - Added `elv_is_pflash_bytes()` and `elv_extract_seed10_from_pflash()` in `core/elv.py` (exact `FUN_ram_00018304` derivation for full 256 KB PFLASH or standalone 1 KB `0x3FC00..0x3FFFF` sector dumps).
  - Added a **“Load PFLASH…”** button in the ELV GUI (header and `37/47` callout) plus automatic sibling-PFLASH detection when opening DFLASH/report folders, propagating the active `seed10` to offline and online operations.
  - Added `--pflash` and `--seed10` CLI flags across `elv inspect`, `virginize-dflash`, `adapt-dflash`, `read-dflash`, `adapt`, `virginize`, and `reset-idac`.
- **`2B ELV / J764` — write-path fix on `37/47` units & live UDS `22 1108` counter:**
  - Fixed `_backup_and_resolve_current_k5()` when only AES-encrypted EEH blocks fail CRC-32 (all 37 unencrypted blocks valid): an explicitly supplied `current_k5` is no longer aborted during pre-write backup (verified live via `22 02F9`), and omitted `current_k5` automatically runs `11 02` boot-window `K_5` recovery. Genuine corruption of unencrypted blocks remains strictly fail-closed.
  - Added live UDS DID `0x1108` (`virgin_opens_left`) polling and GUI display fallback so remaining Virgin test unlocks show even when DFLASH Block 2 is undecrypted (`37/47`).

## 2.3.0-rc11 — 2026-12-01

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc11` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc11` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc11` (поверх `2.3.0-rc10`)
- **`2B ELV / J764` (`3Q0 905 861`) — исправление ошибки `CRC 37/47` (автоопределение `seed10`, пассивное восстановление `K_5` из RAM и строгий fail-closed):**
  - В `elv_parse_dflash()`, `elv_adapt_dflash()` и `elv_virginize_dflash()` добавлено автоматическое определение однородного `seed10` (`0xFF`, `0x00`, `0x55`, `0xAA` и все `0x00..0xFF`) для экземпляров ELV, у которых защищённая область PFLASH `0x0003FC00..0x0003FFFF` заполнена не стандартным байтом `0x17`, с сохранением определённого `seed10` при офлайн-сборке дампов.
  - В `can_elv_read_dflash()` для `SW 0032` добавлена пассивная (read-only) попытка восстановления расшифрованного Блока 34 (`K_5`) из буферов EEH RAM (`0xFFFFD4D5`, `0xFFFFD53D`, `0xFFFFD5A5`) с обязательной двойной проверкой EEH CRC-32 и живой криптоподписи `22 02F9` (при сохранении честного счётчика `37/47` по DFLASH).
  - Исправлен критический fail-closed баг в `core/elv.py`, `can/elv.py` и `gui/screens/elv.py`: при провале CRC-32 на зашифрованных блоках EEH (Блоки 2, 4, 5, 34 — характерные `37/47`) программа больше не подставляет искажённые байты в `K_5`, `IDp`, `IDac`, `Config`, счётчики Блока 2 и `virgin_opens_left`, не запускает заведомо ложную проверку `22 02F9` и не рисует зелёный статус `Ключ K_5: считан`. В интерфейсе и отчёте сохраняются достоверные UDS-данные (`VIN`, `02ED`, `02EE`), выводится понятное пояснение о нестандартном `seed10`, а ранее сохранённые `elv_report.json` очищаются при открытии.
- **`2B ELV / J764` — чтение реальных 64 КБ дампов программатора Renesas V850:**
  - Исправлен сканер `_scan_eeelib_pool()` для 64 КБ дампов программаторов (VVDI / Multiprog и т.п.), где маркер `0x00000000` выставлен только на заголовке записи, а маркер трейлера равен `0xFFFFFFFF` (при сохранении проверки битого трейлера на полных маркерах).
- **`2B ELV / J764` — 8-байтный `0x3DC Gateway_71`, прекондиции `0x3C0` + `0x3DC` перед `2E 02E2` и код `0x03` условий загрузчика ([PR #197](https://github.com/perkthefox/mqb_contitool/pull/197)):**
  - `ELV_GATEWAY_71_ENGINE_STOPPED` (`0x3DC`) расширен с 6 до 8 байт (`01 00 00 00 00 00 00 00`) по спецификации MQB `Gateway_73` (`DLC=8`).
  - В `ElvCanLink` добавлен `send_02e2_preconditions()` — чередование `0x3C0` (`KL_S=0, KL_15=0`, rolling `BZ 0..3`) и 8-байтного `0x3DC` перед `2E 02E2` в `can_elv_adapt()` и `can_elv_virginize()` с адаптивным минимальным шагом `20 мс` между парами (без хвостовой паузы и без лишних задержек на `VAS 6154 / D-PDU`).
  - В `_ELV_PRECONDITION_LABELS` добавлена расшифровка кода `0x03` (`обороты первичного вала КП не равны 0`).

### 🇬🇧 What's New in `2.3.0-rc11` (since `2.3.0-rc10`)
- **`2B ELV / J764` (`3Q0 905 861`) — fix `CRC 37/47` (`seed10` auto-detection, passive SW `0032` RAM `K_5` recovery & strict fail-closed handling):**
  - Added automatic uniform single-byte `seed10` detection (`0xFF`, `0x00`, `0x55`, `0xAA`, and all `0x00..0xFF`) in `elv_parse_dflash()`, `elv_adapt_dflash()`, and `elv_virginize_dflash()` for ELV units whose protected PFLASH `0x0003FC00..0x0003FFFF` region is not padded with `0x17`, preserving the detected `seed10` during offline dump rebuilds.
  - Added strictly read-only SW `0032` Block 34 (`K_5`) fallback in `can_elv_read_dflash()` probing EEH RAM scratch buffers (`0xFFFFD4D5`, `0xFFFFD53D`, `0xFFFFD5A5`) and accepting a key only after both EEH CRC-32 and live `22 02F9` MAC verification succeed (while keeping honest `37/47` DFLASH CRC counts).
  - Fixed fail-closed decoding and UI presentation across `core/elv.py`, `can/elv.py`, and `gui/screens/elv.py`: when encrypted EEH blocks (Blocks 2, 4, 5, 34 — typical `37/47`) fail CRC-32, ContiTool no longer displays garbled bytes for `K_5`, `IDp`, `IDac`, `Config`, Block 2 counters, or `virgin_opens_left`, skips bogus `22 02F9` MAC verification, and never shows a green `Key K_5: read` badge. Valid live UDS fields (`VIN`, `02ED`, `02EE`) remain visible alongside an actionable `seed10` explanation, and legacy saved `elv_report.json` files are sanitized on load.
- **`2B ELV / J764` — real 64 KB Renesas V850 programmer dump compatibility:**
  - Fixed `_scan_eeelib_pool()` so genuine 64 KB programmer dumps (where only the record header slot carries `0x00000000` and trailer slots stay `0xFFFFFFFF`) parse cleanly at `47/47`, while keeping torn-trailer rejection on full-marker dumps.
- **`2B ELV / J764` — 8-byte `0x3DC Gateway_71`, `0x3C0` + `0x3DC` `2E 02E2` preconditions & bootloader precondition `0x03` ([PR #197](https://github.com/perkthefox/mqb_contitool/pull/197)):**
  - Extended `ELV_GATEWAY_71_ENGINE_STOPPED` (`0x3DC`) from 6 bytes to 8 bytes (`01 00 00 00 00 00 00 00`) matching MQB `Gateway_73` `DLC=8`.
  - Added `ElvCanLink.send_02e2_preconditions()` interleaving `0x3C0` (`KL_S=0, KL_15=0`, rolling `BZ 0..3`) and 8-byte `0x3DC` before `2E 02E2` in `can_elv_adapt()` and `can_elv_virginize()` with adaptive `20 ms` minimum pair spacing (zero trailing wait and zero extra delay on `VAS 6154 / D-PDU`).
  - Added bootloader precondition `0x03` (`transmission input speed not zero`) to `_ELV_PRECONDITION_LABELS`.

## 2.3.0-rc10 — 2026-12-01

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc10` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc10` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc10` (поверх `2.3.0-rc9`)
- **Адаптер `CAN Hacker 3.x` (`canhacker.ru`) со встроенным терминатором `120 Ом` ([PR #104](https://github.com/perkthefox/mqb_contitool/pull/104)):**
  - Добавлен нативный транспорт `CanHackerBus` (`python-can` `BusABC`, бинарный протокол `CarBUS Analyzer` по `pyserial`, 11/29-битные кадры, пакетная отправка `send_batch`, ресинхронизация потока и персистентные настройки канала/терминатора в `contitool_runs/canhacker.json`).
  - Подключён во все нативные и мостовые списки интерфейсов (`J533`, `FPK_E`, `Kombi VDD`, `BCM`, `MRR`, `ELV`, `J533 RAM-мост`).
  - Автоопределение по имени (`CAN Hacker` / `CarBUS`); для безымянных `STM32 VCP (0483:5740)` в списке адаптеров предлагаются оба протокола (`SLCAN` и `CAN Hacker`), не ломая существующие `STM32 CANable`.
  - В CLI добавлены `contitool canhacker info --port COMx` и `contitool canhacker terminator --port COMx --on|--off [-c N]`; в GUI-окне подключения добавлен переключатель встроенного терминатора `120 Ом` (с возможностью работы и при выключенном встроенном терминаторе в авто или с внешним резистором).
- **`2B ELV / J764` (`3Q0 905 861` SW `0032`) — поддержание `0x3DC Gateway_71` во время `UDS 2E 02E2` на `VAS 6154 / D-PDU` ([#194](https://github.com/perkthefox/mqb_contitool/issues/194)):**
  - Прошивка `3Q0 905 861` SW `0032` проверяет актуальность кадра `0x3DC Gateway_71` с жёстким таймаутом `75 мс` (`15 × 5 мс`). На адаптерах `VAS 6154 / D-PDU RawMode` многокадровая передача `2E 02E2` (`FF + FC + 7 CF`) может занимать ~`100 мс`, из-за чего таймаут `0x3DC` истекал до сборки запроса (`NRC 0x22 conditionsNotCorrect`).
  - Добавлено однопоточное обновление `0x3DC Gateway_71` прямо во время передачи `2E 02E2` (сразу после получения `FlowControl` и каждые `≥25 мс` между `ConsecutiveFrame`) в `can_elv_virginize()` и `can_elv_adapt()`.
- **`2B ELV / J764` — надёжное NM-пробуждение на стенде, разрешение пробуждения на `D-PDU RawMode` и 29-битный fallback при сканировании ([#195](https://github.com/perkthefox/mqb_contitool/issues/195)):**
  - В `_can_send_direct_wake()` разрешена отправка прямых кадров пробуждения на `D-PDU RawMode` с открытым каналом `h_tx`, даже пока от спящего ЭБУ ещё не пришёл первый кадр (`_raw_prime_unproven=True`).
  - Ожидание после отправки NM-пробуждения `0x1B000010` увеличено с `45 мс` (`3 × 15 мс`) до `~240–260 мс` с ранним выходом по приходу живых кадров ELV (`0x1B000031`, `0x17F00031`, `0x0656`) + паузой стабилизации `30 мс` (перекрывает реальное время пробуждения `85–148 мс`).
  - В опрос `2B ELV` при сканировании шины, идентификации и работе с DTC добавлен fallback на 29-битный UDS `0x17FC0231 → 0x17FE0231`, если 11-битный `0x731 → 0x79B` не ответил после пробуждения.
- **`13 ACC Radar (MRR)` `SW 0771` ([#193](https://github.com/perkthefox/mqb_contitool/issues/193)):** подтверждено закрытие исправлением `Gen 2 MPC5675K` `TLB1[0x15]` / SRAM из `v2.3.0-rc9`.

### 🇬🇧 What's New in `2.3.0-rc10` (since `2.3.0-rc9`)
- **`CAN Hacker 3.x` (`canhacker.ru`) adapter support with built-in `120 Ω` terminator ([PR #104](https://github.com/perkthefox/mqb_contitool/pull/104)):**
  - Added native `CanHackerBus` (`python-can` `BusABC`) implementing the binary `CarBUS Analyzer` protocol over `pyserial` (11/29-bit frames, `send_batch`, stream resynchronization, and persisted channel/terminator settings in `contitool_runs/canhacker.json`).
  - Wired into all native and gateway-bridge interface lists (`J533`, `FPK_E`, `Kombi VDD`, `BCM`, `MRR`, `ELV`, `J533` RAM bridge).
  - Auto-detects named `CAN Hacker` / `CarBUS` ports and offers both `SLCAN` and `CAN Hacker` for generic `STM32 VCP (0483:5740)` ports so existing `STM32 CANable` setups remain unaffected.
  - Added `contitool canhacker info --port COMx` and `contitool canhacker terminator --port COMx --on|--off [-c N]` CLI commands, plus a built-in `120 Ω` terminator toggle in the GUI connection dialog (supporting both ON on bench and OFF in-vehicle / with external termination).
- **`2B ELV / J764` (`3Q0 905 861` SW `0032`) — `0x3DC Gateway_71` refresh during `UDS 2E 02E2` on `VAS 6154 / D-PDU` ([#194](https://github.com/perkthefox/mqb_contitool/issues/194)):**
  - `3Q0 905 861` SW `0032` enforces a strict `75 ms` (`15 × 5 ms`) timeout on `0x3DC Gateway_71` when processing `2E 02E2`. Over `VAS 6154 / D-PDU RawMode`, the 8-frame ISO-TP transfer (`FF + FC + 7 CF`) can take ~`100 ms`, causing `0x3DC` to expire mid-transfer (`NRC 0x22 conditionsNotCorrect`).
  - Added single-threaded `0x3DC Gateway_71` interleaving inside `ElvCanLink` during `can_elv_virginize()` and `can_elv_adapt()` (immediately after ISO-TP `FlowControl` and every `≥25 ms` between `ConsecutiveFrame`s).
- **`2B ELV / J764` — reliable bench NM wakeup, `D-PDU RawMode` wake gating & 29-bit scan fallback ([#195](https://github.com/perkthefox/mqb_contitool/issues/195)):**
  - Updated `_can_send_direct_wake()` to allow direct bench wake frames on `D-PDU RawMode` links with an open `h_tx` handle even while `_raw_prime_unproven=True` (before a sleeping ECU emits its first frame).
  - Extended post-`0x1B000010` wakeup polling from `45 ms` (`3 × 15 ms`) to up to `~240–260 ms` with early exit upon receiving live ELV traffic (`0x1B000031`, `0x17F00031`, `0x0656`) plus a `30 ms` settle window (covering the observed `85–148 ms` cold-wakeup latency).
  - Added 29-bit UDS fallback (`0x17FC0231 → 0x17FE0231`) in bus scan, `can_identify()`, and direct DTC helpers when 11-bit `0x731 → 0x79B` does not answer after wakeup.
- **`13 ACC Radar (MRR)` `SW 0771` ([#193](https://github.com/perkthefox/mqb_contitool/issues/193)):** confirmed addressed by the `Gen 2 MPC5675K` `TLB1[0x15]` / SRAM layout fix shipped in `v2.3.0-rc9`.

---

## 2.3.0-rc9 — 2026-12-01

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc9` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc9` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc9` (поверх `2.3.0-rc8`)
- **`17 Kombi VDD (V850E2)` — таймер блокировки `FD11` (`60 с+`), ответ `6E FD 11 FF*23` и дельта `SA1` для `SW 4270 / 4291` ([#192](https://github.com/perkthefox/mqb_contitool/issues/192)):**
  - Для подтверждённых панелей `SW 4270` и `SW 4291` по умолчанию используется дельта `SA1 = +0x4E87` (с автоматическим откатом `+0x4E87 ↔ +0xB80B`).
  - После таймаута `S3` и при активном таймере `2E FD 11 0E` сначала проверяется уже загруженный ключ `EEL 0x0063` в ОЗУ без повторного вызова `_stage_eel63()`, что исключает эскалацию блокировки `10 с → 60 с`.
  - Таймаут ожидания `_wait_fd11_timer_ready()` увеличен с `35 с` до `180 с` (с поддержкой отмены, выводом остатка времени и явной ошибкой при неснятом таймере).
  - Добавлено распознавание заблокированных ответов вызова `FD11` (`6E FD 11 FF*23` / `00*23`) с повторным ожиданием таймера вместо отправки ошибочного `2E FD 11 04`, убраны лишние холостые сбросы `2E FD 11 04` при повторной авторизации.
- **`17 FPK_E / AID` — исправление `saved_return` для `SW 4193` (`6F0 920 790 A`) и безопасный поиск в стеке ([#176](https://github.com/perkthefox/mqb_contitool/issues/176)):**
  - В профиле `4193` исправлен адрес возврата в стеке с `0xFEDC3378` (стек `Task 1`) на точный адрес `0xFEDC90A4` (стек UDS-задачи `Task 2`: `0xFEDC812C..0xFEDC912C` минус глубина фреймов `0x88`).
  - Добавлен безопасный fallback-поиск `_scan_live_saved_return()` по окну стека RH850 (`0xFEDC2000..0xFEDCD000`) с подтверждением уникального совпадения повторным чтением `0x23`.
- **`13 ACC Radar (MRR)` — исправление записи `Code Flash` на `Gen 2 MPC5675K` (`0682` / `0780`) и гейт для радаров `2Q0` ([#174](https://github.com/perkthefox/mqb_contitool/issues/174), [#178](https://github.com/perkthefox/mqb_contitool/issues/178), [#180](https://github.com/perkthefox/mqb_contitool/issues/180), [#183](https://github.com/perkthefox/mqb_contitool/issues/183)):**
  - В дескрипторе `TLB1` для `Gen 2` исправлен размер страницы `tsz = 0x06` (`64 КиБ`) → `0x07` (`128 КиБ`), а все профили `MPC5675K` (`0682`, `X720`, `0771`, `0780`) переведены на `TLB1[0x15]` (`0x40040000..0x4005FFFF`).
  - Буферы и драйверы `Gen 2` перенесены из занятой области `0x40038000..0x40039FFF` в свободную область `0x40057000..0x4005FFFF` (`0x40057000` / `0x40057100` / `0x4005A800`), а опорный указатель перенесён с `0x40000048` (внутри 5%-канарейки системного стека `0x40000000..0x40000664`) на `0x40000748` с маркером `0x4005FC08`. Драйверы `Gen 1` (`MPC5674K`) сохранены без изменений.
  - Для не-Bosch радаров (`2Q0` / Continental) добавлена быстрая предварительная проверка паспорта UDS до 4-канального перебора моста `J533` и немедленная остановка XCP/прошивки без попыток `Login 24085` (чтение UDS-статуса при этом остаётся доступным).
- **`09 BCM` (`SW 0112`) и `19 J533 RAM-мост` — верификация `Stage 2` / `WFS 80 01` и подсказка по проводке `BURST-NA` ([#169](https://github.com/perkthefox/mqb_contitool/issues/169), [#172](https://github.com/perkthefox/mqb_contitool/issues/172)):**
  - В чтении `Job 3` для `09 BCM` добавлены повторная отправка и XCP-проверка записи `queue[0]` и `job3_state` после `Stage 2` с паузой `0.15 с`, повтор `request_wfs` при транспортных сбоях и подробный вывод `queue0`/`cur`/`sel`/`wfs_resp`/`wfs_err` при остановке планировщика.
  - В ошибку `BURST-NA` моста `J533` добавлена подсказка проверить подключение блока именно к целевой подшине шлюза (например, `Komfort CAN ch0`), а не напрямую на `Diag CAN (ch3)`.

### 🇬🇧 What's New in `2.3.0-rc9` (since `2.3.0-rc8`)
- **`17 Kombi VDD (V850E2)` — stepped `FD11` lockout timer (`60 s+`), locked `6E FD 11 FF*23` challenge & `SW 4270 / 4291` `SA1` delta ([#192](https://github.com/perkthefox/mqb_contitool/issues/192)):**
  - Defaulted verified `SW 4270` and `SW 4291` clusters to `SA1 delta = +0x4E87` (with automatic `+0x4E87 ↔ +0xB80B` fallback).
  - Deferred `EEL 0x0063` re-staging after `S3` timeouts and reused already-staged RAM when `2E FD 11 0E` reports an active timer, avoiding redundant staging that escalated the lockout timer from `10 s` to `60 s`.
  - Extended `_wait_fd11_timer_ready()` timeout from `35 s` to `180 s` with cancelable polling, remaining-time logging, and an explicit bilingual error instead of silent fallthrough.
  - Detected locked `FD11` placeholder challenges (`6E FD 11 FF*23` / `00*23`) and waited for timer clearance instead of sending an invalid `2E FD 11 04`, and removed unconditional dummy `04` clears on saved-session authentication.
- **`17 FPK_E / AID` — `SW 4193` (`6F0 920 790 A`) `saved_return` fix & live stack-window fallback ([#176](https://github.com/perkthefox/mqb_contitool/issues/176)):**
  - Fixed profile `4193` `saved_return` from `0xFEDC3378` (`Task 1` stack) to `0xFEDC90A4` (`Task 2` UDS stack `0xFEDC812C..0xFEDC912C` minus `0x88` call-frame depth).
  - Added bounded `_scan_live_saved_return()` across the RH850 task stack window (`0xFEDC2000..0xFEDCD000`), requiring a single unique 4-byte-aligned match confirmed by a second `0x23` read.
- **`13 ACC Radar (MRR)` — Gen 2 `MPC5675K` (`0682` / `0780`) `TLB1`/SRAM layout fix & `2Q0` non-Bosch gate ([#174](https://github.com/perkthefox/mqb_contitool/issues/174), [#178](https://github.com/perkthefox/mqb_contitool/issues/178), [#180](https://github.com/perkthefox/mqb_contitool/issues/180), [#183](https://github.com/perkthefox/mqb_contitool/issues/183)):**
  - Fixed Gen 2 `TLB1` descriptor page size from `tsz = 0x06` (`64 KiB`) to `0x07` (`128 KiB`) and switched all `MPC5675K` profiles (`0682`, `X720`, `0771`, `0780`) to `TLB1[0x15]` (`0x40040000..0x4005FFFF`).
  - Moved Gen 2 scratch buffers and drivers out of live application RAM (`0x40038000..0x40039FFF`) into free SRAM `0x40057000..0x4005FFFF` (`0x40057000` / `0x40057100` / `0x4005A800`), and moved the `TLB1` pointer slot from `0x40000048` (inside the periodic `0x40000000..0x40000664` 5% system-stack canary) to `0x40000748` with sentinel `0x4005FC08`. Gen 1 (`MPC5674K`) driver binaries remain byte-for-byte identical.
  - Added a fast UDS passport pre-check prior to the 4-channel `J533` bridge scan and blocked XCP/flashing immediately on non-Bosch (`2Q0` / Continental) radars without attempting `Login 24085` (while keeping UDS status reads available).
- **`09 BCM` (`SW 0112`) & `19 J533 RAM-Bridge` — `Stage 2` / `WFS 80 01` verification & `BURST-NA` wiring hint ([#169](https://github.com/perkthefox/mqb_contitool/issues/169), [#172](https://github.com/perkthefox/mqb_contitool/issues/172)):**
  - Added `Stage 2` retry + XCP verification of `queue[0]` and `job3_state` with a `0.15 s` settle pause, transport retry on `request_wfs`, and `queue0`/`cur`/`sel`/`wfs_resp`/`wfs_err` diagnostics when Job 3 stalls.
  - Clarified the `J533` bridge `BURST-NA` error to check that the target ECU is connected to the gateway's target sub-bus (e.g. `Komfort CAN ch0`) rather than directly to `Diag CAN (ch3)`.

---

## 2.3.0-rc8 — 2026-11-30

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc8` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc8` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc8` (поверх `2.3.0-rc7`)
- **`19 J533 RAM-мост` — питание CAN-трансиверов (`P18_3`) и входные буферы `PIS0/PIS1` после `SWRESA` ([#114](https://github.com/perkthefox/mqb_contitool/issues/114), [#117](https://github.com/perkthefox/mqb_contitool/issues/117), [#124](https://github.com/perkthefox/mqb_contitool/issues/124), [#141](https://github.com/perkthefox/mqb_contitool/issues/141), [#152](https://github.com/perkthefox/mqb_contitool/issues/152)):**
  - В `build_j533_can_bridge_applet()` добавлены включение 5-вольтовой шины CAN-трансиверов (`PMC18` / `P18` / `PM18`, пин `P18_3` → выход `HIGH`) и инициализация триггеров Шмитта `PIS0 = 0x5FEF` / `PIS1 = 0x0AAA` на входных линиях RX — после программного сброса `SWRESA` ведомые шины (`Komfort` / `Extended` / `Drive`) больше не «глохнут» при работе через RAM-мост `J533`.
- **`17 Kombi VDD (V850E2)` — Audi 8V `0xFEDCxxxx`, `SW 4270` (`22 Б EEL 0x0066` / `76 Б 0x0068`), `SW 0570` (`delta = -2`) и быстрый отказ `SW 2501` ([#120](https://github.com/perkthefox/mqb_contitool/issues/120), [#122](https://github.com/perkthefox/mqb_contitool/issues/122), [#125](https://github.com/perkthefox/mqb_contitool/issues/125), [#138](https://github.com/perkthefox/mqb_contitool/issues/138), [#150](https://github.com/perkthefox/mqb_contitool/issues/150), [#157](https://github.com/perkthefox/mqb_contitool/issues/157)):**
  - Для панелей Audi 8V (`8V0 920 971 Q SW 6423`, `8V0 920 871 F SW 4291`) добавлены адреса буфера `NvM staging` и полный скан диапазона `0xFEDCxxxx` при извлечении ключа `SL 7`, а также исправлена проверка кортежа `_is_valid_kombi_sl7_record()[0]` при переиспользовании сессии `SL 7`.
  - Для `5G1 920 658 SW 4270` сохраняются все `20` байт полезной нагрузки `EEL 0x0066` (без усечения до `15` байт) и 76-й байт `EEL 0x0068` (флаг `KESSY`), автоматически расширяется набор защищённых записей `wr_privileged_eel_ids`, добавлена эскалация на `2E FD E3` + восстановление `SL 7` при `7F 3D 33` и унифицирован размер буфера подгрузки `0x0068` (`75 / 76 Б`).
  - Для `8V0 920 860 SW 0570` (`112` блоков EEL) добавлен автопоиск сдвига NvM-блоков (`nvm_block_delta = -2`), защита от выхода за границы таблицы (`6E != 6E FD 3A`, например `6E 00 00 01` — немедленный останов без повторов), корректный расчёт блока перезагрузки `0x0068` в `finally:` и сохранение хвостовых байтов 41-байтной кодировки `EEL 0x0030` без перезаписи `CRC-16`.
  - На прошивках `SW 2501` (`3V0 920 711 C`, `565 920 740 B`), где все чтения ОЗУ по `UDS 0x23` после `SA1` закрыты ответом `7F 23 33`, сканер завершается быстро (без тысяч холостых запросов) и выводит фактические `F187 / F189` подключённой панели.
- **`17 FPK_E / AID` — профиль `SW 4193` (`6F0 920 790 A`), `SW 5320` / `1691`, блокировка Magneti Marelli / JCI и диагностика `14 ED/EE/EF` ([#108](https://github.com/perkthefox/mqb_contitool/issues/108), [#121](https://github.com/perkthefox/mqb_contitool/issues/121), [#130](https://github.com/perkthefox/mqb_contitool/issues/130), [#134](https://github.com/perkthefox/mqb_contitool/issues/134), [#147](https://github.com/perkthefox/mqb_contitool/issues/147), [#149](https://github.com/perkthefox/mqb_contitool/issues/149), [#151](https://github.com/perkthefox/mqb_contitool/issues/151), [#154](https://github.com/perkthefox/mqb_contitool/issues/154), [#155](https://github.com/perkthefox/mqb_contitool/issues/155)):**
  - По прошивке `FL_6F0920790A_4193___S.frf` добавлен и проверен в QEMU профиль **`4193`** (`6F0 920 790 A`, `FPKE_4193_TEMPLATE`, `g_CurrentSecLevel = 0xFEDFCBEF`, `forged_ptr = 0xFEDFCBE9`, `caller_return = 0x0009C970`), а также добавлен fallback по номеру `6F0920790`.
  - Добавлены выделенные профили **`5320`** (`83A 920 700 D`, `caller_return = 0x0009DC9E`) и **`1691`** (`565 920 790 A`, `caller_return = 0x000AA6F8`, помечен как требующий `.frf` для полного подтверждения ОЗУ) с автоуточнением по стеку.
  - Расширено распознавание не-Continental панелей (`Magneti Marelli MM7/MM9/MM-/EV_DashBoardMM`, `JCI/Visteon WJ3/FO3`) с блокировкой до отправки кадров инициализации `0x1BFCA2EC`.
  - При активном отказе панели по `0x1BFCA2EE` (`14 ED` / `14 EE` / `14 EF`) вход в `Level 8` прерывается сразу с понятным двуязычным сообщением (не путая с обрывом CAN/питания), при этом рабочие кадры прогресса (`14 00` / `14 01`) не вызывают ложных срабатываний.
- **`09 BCM` и `2B ELV` — профили `SW 0112` (`5Q0 937 084 S`) и `SW 0137` (`5Q0 937 085 AC`), исправление `send_frame` / `7F 22 21` и быстрый отказ `ELV` ([#112](https://github.com/perkthefox/mqb_contitool/issues/112), [#118](https://github.com/perkthefox/mqb_contitool/issues/118), [#123](https://github.com/perkthefox/mqb_contitool/issues/123), [#126](https://github.com/perkthefox/mqb_contitool/issues/126), [#127](https://github.com/perkthefox/mqb_contitool/issues/127), [#129](https://github.com/perkthefox/mqb_contitool/issues/129), [#131](https://github.com/perkthefox/mqb_contitool/issues/131), [#152](https://github.com/perkthefox/mqb_contitool/issues/152)):**
  - По прошивкам `FL_5Q0937084S__0112_S.frf` и `FL_5Q0937085AC_0137_S.frf` добавлены полные профили **`s_0112`** (`5Q0 937 084 S/N/J/E`, `SW 0112`, 9 слотов очереди) и **`ac_0137`** (`5Q0 937 085 AC/BD/F/J/M/Q`, `SW 0137`, 8 слотов очереди) в ядре, CLI (`--profile`) и GUI — при этом мульти-ПО блок `5Q0 937 085 T` (`SW 0124`) не перенаправляется ошибочно на `ac_0137`.
  - Исправлен вызов `link.send_frame()` при пробуждении `09 BCM` через шлюз, добавлена защита от сырых wake-кадров при активной аппаратной UDS-сессии D-PDU (`_hw_uds`), добавлено 3-кратное пробуждение Komfort + быстрая проверка UDS-доступности моста и повтор `xcp_connect()`.
  - При `7F 22 21` (`busyRepeatRequest`) / `7F 22 22` на запросе CP-вызова `22 02 F9` выполняется безопасный повтор с переключением сессии `10 01 → 10 03` без аварийного `11 01` посреди записи ключей.
  - В `2B ELV` добавлена быстрая диагностика пустых ответов `0x1BFD8A0B` (`5Q0 905 861 A SW 0120`, `2Q0 905 861 A SW 0021` — останов через 8 кадров по Pool 0/1 вместо 4096) и периодический сброс очереди TX D-PDU (`_maybe_recycle_tx()`).
- **`13 ACC Radar (MRR)` — исправление карты SRAM / `TLB1` на `Gen 2 MPC5675K` (`0780`), устойчивый XCP и отказ от лишнего перечитывания `CodeFlash` ([#116](https://github.com/perkthefox/mqb_contitool/issues/116), [#124](https://github.com/perkthefox/mqb_contitool/issues/124), [#140](https://github.com/perkthefox/mqb_contitool/issues/140), [#141](https://github.com/perkthefox/mqb_contitool/issues/141), [#142](https://github.com/perkthefox/mqb_contitool/issues/142), [#143](https://github.com/perkthefox/mqb_contitool/issues/143), [#144](https://github.com/perkthefox/mqb_contitool/issues/144), [#145](https://github.com/perkthefox/mqb_contitool/issues/145)):**
  - По статическому анализу `FL_5Q0907572S_0780___S.odx` исправлена карта памяти и драйвер записи секторов для `Gen 2` (`MPC5675K`: `0682`, `X720`, `0771`, `0780`): `user_stack_canary_addr = 0x4007A000`, `flash_driver_upper_phys = 0x40076000`, записи `TLB1[0x12]` / `TLB1[0x13]` с точным восстановлением `MAS2`/`MAS3` — устранена порча пользовательского стека и перезагрузка по сторожевому таймеру при записи CP/SWaP.
  - В `xcp_connect_and_unlock()` отбрасываются задержанные 1-байтные ACK `0xFF` от `DISCONNECT` и устаревшие DTO; добавлены безопасные повторы с ресинхронизацией `MTA` и обработкой коротких DTO для `xcp_read_memory` / `xcp_build_checksum` / `verify_region_checksum`, масштабирование таймаута XCP под `D-PDU` (`≥ 1.5 с`) и `maybe_recycle_tx()` с блокировкой на время SRAM-выполнения.
  - Убрано повторное перечитывание 512 КБ секторов (`pre_read_sectors`) перед записью CP/SWaP, добавлена блокировка записи `CodeFlash` и быстрого чтения `0x77E` через штатную маршрутизацию `J533` без RAM-моста, а также повторное пробуждение при откате на штатный шлюз.

### 🇬🇧 What's New in `2.3.0-rc8` (since `2.3.0-rc7`)
- **`19 J533 RAM-Bridge` — transceiver 5 V rail (`P18_3`) & `PIS0/PIS1` input buffers after `SWRESA` ([#114](https://github.com/perkthefox/mqb_contitool/issues/114), [#117](https://github.com/perkthefox/mqb_contitool/issues/117), [#124](https://github.com/perkthefox/mqb_contitool/issues/124), [#141](https://github.com/perkthefox/mqb_contitool/issues/141), [#152](https://github.com/perkthefox/mqb_contitool/issues/152)):**
  - Updated `build_j533_can_bridge_applet()` to enable the CAN transceiver 5 V rail (`PMC18` / `P18` / `PM18`, `P18_3` driven `HIGH`) and configure Schmitt4 RX input buffers (`PIS0 = 0x5FEF`, `PIS1 = 0x0AAA`), preventing sub-buses (`Komfort` / `Extended` / `Drive`) from going deaf after `SWRESA`.
- **`17 Kombi VDD (V850E2)` — Audi 8V `0xFEDCxxxx` RAM scan, `SW 4270` (`22 B EEL 0x0066` / `76 B 0x0068`), `SW 0570` (`delta = -2`) & `SW 2501` fail-fast ([#120](https://github.com/perkthefox/mqb_contitool/issues/120), [#122](https://github.com/perkthefox/mqb_contitool/issues/122), [#125](https://github.com/perkthefox/mqb_contitool/issues/125), [#138](https://github.com/perkthefox/mqb_contitool/issues/138), [#150](https://github.com/perkthefox/mqb_contitool/issues/150), [#157](https://github.com/perkthefox/mqb_contitool/issues/157)):**
  - Added Audi 8V (`8V0 920 971 Q SW 6423`, `8V0 920 871 F SW 4291`) `0xFEDCxxxx` staging addresses and full-scan support for `SL 7` key extraction, and fixed `_is_valid_kombi_sl7_record()[0]` tuple truthiness on reused `SL 7` sessions.
  - Preserved all `20` payload bytes of `EEL 0x0066` and the 76th byte (`KESSY`) of `EEL 0x0068` on `5G1 920 658 SW 4270`, auto-promoted `wr_privileged_eel_ids`, added `0x3D NRC 0x33` escalation to `2E FD E3` + `SL 7` restore, and unified `75 / 76 B` `0x0068` staging sizes.
  - Added automatic `nvm_block_delta` discovery (`-2`) for 112-block `8V0 920 860 SW 0570`, strict no-retry abort on out-of-bounds `6E != 6E FD 3A` (e.g. `6E 00 00 01`), dynamic `0x0068` reload block resolution in `finally:`, and preserved trailing bytes of 41-byte `EEL 0x0030` coding records without overwriting CRC-16.
  - Added fast-fail detection on `SW 2501` clusters (`3V0 920 711 C`, `565 920 740 B`) where all `UDS 0x23` RAM reads after `SA1` return `NRC 0x33`, reporting the actual connected `F187 / F189` identity.
- **`17 FPK_E / AID` — FRF-verified `SW 4193` (`6F0 920 790 A`), `SW 5320` / `1691`, Magneti Marelli / JCI blocking & `14 ED/EE/EF` diagnostics ([#108](https://github.com/perkthefox/mqb_contitool/issues/108), [#121](https://github.com/perkthefox/mqb_contitool/issues/121), [#130](https://github.com/perkthefox/mqb_contitool/issues/130), [#134](https://github.com/perkthefox/mqb_contitool/issues/134), [#147](https://github.com/perkthefox/mqb_contitool/issues/147), [#149](https://github.com/perkthefox/mqb_contitool/issues/149), [#151](https://github.com/perkthefox/mqb_contitool/issues/151), [#154](https://github.com/perkthefox/mqb_contitool/issues/154), [#155](https://github.com/perkthefox/mqb_contitool/issues/155)):**
  - Added QEMU-verified profile **`4193`** from `FL_6F0920790A_4193___S.frf` (`6F0 920 790 A`, `FPKE_4193_TEMPLATE`, `g_CurrentSecLevel = 0xFEDFCBEF`, `forged_ptr = 0xFEDFCBE9`, `caller_return = 0x0009C970`) and `6F0920790` fallback.
  - Added dedicated **`5320`** (`83A 920 700 D`, `caller_return = 0x0009DC9E`) and **`1691`** (`565 920 790 A`, `caller_return = 0x000AA6F8`, kept unverified until `.frf` confirms all RAM mirrors) profiles with stack auto-refinement.
  - Blocked non-Continental `Magneti Marelli` (`MM7/MM9/MM-/EV_DashBoardMM`) and `JCI/Visteon` (`WJ3/FO3`) clusters prior to `0x1BFCA2EC` arming.
  - Immediately abort with an actionable bilingual diagnostic on `0x1BFCA2EE` rejection frames (`14 ED` / `14 EE` / `14 EF`) instead of misreporting wiring/power faults, while ignoring valid progress frames (`14 00` / `14 01`).
- **`09 BCM` & `2B ELV` — `SW 0112` (`5Q0 937 084 S`) & `SW 0137` (`5Q0 937 085 AC`) profiles, `send_frame` / `7F 22 21` fixes & `ELV` fast-fail ([#112](https://github.com/perkthefox/mqb_contitool/issues/112), [#118](https://github.com/perkthefox/mqb_contitool/issues/118), [#123](https://github.com/perkthefox/mqb_contitool/issues/123), [#126](https://github.com/perkthefox/mqb_contitool/issues/126), [#127](https://github.com/perkthefox/mqb_contitool/issues/127), [#129](https://github.com/perkthefox/mqb_contitool/issues/129), [#131](https://github.com/perkthefox/mqb_contitool/issues/131), [#152](https://github.com/perkthefox/mqb_contitool/issues/152)):**
  - Added FRF-extracted **`s_0112`** (`5Q0 937 084 S/N/J/E`, `SW 0112`, 9 queue slots, from `FL_5Q0937084S__0112_S.frf`) and **`ac_0137`** (`5Q0 937 085 AC/BD/F/J/M/Q`, `SW 0137`, 8 queue slots, from `FL_5Q0937085AC_0137_S.frf`) profiles across core, CLI (`--profile`), and GUI, without misrouting multi-SW `5Q0 937 085 T` (`SW 0124`).
  - Fixed `link.send_frame()` in gateway wake retries, guarded raw wake helpers when D-PDU hardware UDS (`_hw_uds`) is active, and added 3× Komfort wake bursts, bridge UDS reachability fast-fail, and `xcp_connect()` wake retries.
  - Retried transient `7F 22 21` (`busyRepeatRequest`) / `7F 22 22` on `22 02 F9` CP challenge reads using safe `10 01 → 10 03` session toggles with no mid-write `11 01` hard reset.
  - Added 8-frame Pool 0/1 all-zero fast-fail detection on unsupported `2B ELV` units (`5Q0 905 861 A SW 0120`, `2Q0 905 861 A SW 0021`) plus periodic D-PDU TX recycling (`_maybe_recycle_tx()`).
- **`13 ACC Radar (MRR)` — Gen 2 `MPC5675K` (`0780`) SRAM/`TLB1` fix, resilient XCP retries & single-pass sector flashing ([#116](https://github.com/perkthefox/mqb_contitool/issues/116), [#124](https://github.com/perkthefox/mqb_contitool/issues/124), [#140](https://github.com/perkthefox/mqb_contitool/issues/140), [#141](https://github.com/perkthefox/mqb_contitool/issues/141), [#142](https://github.com/perkthefox/mqb_contitool/issues/142), [#143](https://github.com/perkthefox/mqb_contitool/issues/143), [#144](https://github.com/perkthefox/mqb_contitool/issues/144), [#145](https://github.com/perkthefox/mqb_contitool/issues/145)):**
  - Corrected Gen 2 `MPC5675K` (`0682`, `X720`, `0771`, `0780`) SRAM layout and flash-driver `TLB1` mapping from `FL_5Q0907572S_0780___S.odx` (`user_stack_canary_addr = 0x4007A000`, `flash_driver_upper_phys = 0x40076000`, `TLB1[0x12]` / `TLB1[0x13]` with exact `MAS2`/`MAS3` restore), preventing User Stack corruption and watchdog resets during CP/SWaP writes.
  - Discarded stale 1-byte `0xFF` `DISCONNECT` ACKs and stale DTOs during `xcp_connect_and_unlock()`, added MTA-resyncing retries and stray short-DTO recovery on `xcp_read_memory` / `xcp_build_checksum` / `verify_region_checksum`, scaled D-PDU XCP timeouts (`≥ 1.5 s`), and added `maybe_recycle_tx()` guarded with `no_link_recycle()` around SRAM execution.
  - Eliminated the redundant 512 KB sector pre-read (`pre_read_sectors`) before CP/SWaP flashing, blocked `CodeFlash` writes and `0x77E` fast bursts over native J533 routing without the RAM-bridge, and added post-bridge gateway settle retries.

---

## 2.3.0-rc7 — 2026-11-29

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc7` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc7` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc7` (поверх `2.3.0-rc6`)
- **`17 FPK_E / Kombi VDD` — диагностика состояния транспондера по `22 02EE` и понятная расшифровка `7F 2E 25` при обучении ключей на штатной катушке:**
  - В `decode_fpke_02ee()` добавлена расшифровка битов байта 0 (`0x80` = `transponder_var_ok`, `0x40` = `transponder_known`, `0x20` = `transponder_locked`), подтверждённая по прошивкам `Kombi SW 0310 / 2220`.
  - В `fpke_coil_poll_transponder()` увеличен таймаут чтения `22 02EE` до `3.5 с` (для активного LF-опроса транспондера), а кнопка **«Опросить катушку (02E4)»** теперь сразу показывает статус чипа: `свой обученный` / `ЗАЛОЧЕН под чужое авто — б/у` (с предупреждающей подсветкой в диалоге) / `чистый / незалочен`.
  - В `fpke_learn_next_key_on_coil()` при получении `NRC 0x25` (`7F 2E 25`) автоматически выполняется контрольный опрос катушки (`02E4` + `02EE`), после чего вместо голого `7f2e25` выводится точная причина: залоченный б/у транспондер Megamos AES, невидимый/несовместимый ключ (например, `MQB49 / 5C` вроде `6F0...` вместо `MQB48`), уже обученный рабочий ключ в катушке или таймаут записи болванки.

### 🇬🇧 What's New in `2.3.0-rc7` (since `2.3.0-rc6`)
- **`17 FPK_E / Kombi VDD` — `22 02EE` transponder lock-bit decoding & actionable `7F 2E 25` LF coil learning diagnostics:**
  - Extended `decode_fpke_02ee()` with byte-0 transponder status flags (`0x80` = `transponder_var_ok`, `0x40` = `transponder_known`, `0x20` = `transponder_locked`), verified against `Kombi SW 0310 / 2220` firmware.
  - Raised `22 02EE` timeout in `fpke_coil_poll_transponder()` to `3.5 s` (covering active LF transponder polling) and surfaced transponder state (`known/learned`, `LOCKED to another vehicle — used` with warning highlight in the dialog, or `blank / unlocked`) directly in **Poll Coil (02E4)**.
  - Caught `NRC 0x25` (`7F 2E 25`) in `fpke_learn_next_key_on_coil()` to automatically re-poll the coil (`02E4` + `02EE`) and report the exact cause instead of raw `7f2e25`: foreign locked used Megamos AES transponder, undetected/incompatible key generation (such as `MQB49 / 5C` `6F0...` on an `MQB48` cluster), already-learned own key held at the coil, or blank chip write timeout.

---

## 2.3.0-rc6 — 2026-11-29

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc6` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc6` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc6` (поверх `2.3.0-rc5`)
- **`17 Kombi VDD (V850E2)` — автовычисление `.secdata` через `22 FE 30`, исправление порчи `FD11 ID`, `7F 2E 33` / `7F 3D 33` и вывод из `Key mode 2-3` ([#69](https://github.com/perkthefox/mqb_contitool/issues/69), [#109](https://github.com/perkthefox/mqb_contitool/issues/109), [#110](https://github.com/perkthefox/mqb_contitool/issues/110), [#111](https://github.com/perkthefox/mqb_contitool/issues/111), [#112](https://github.com/perkthefox/mqb_contitool/issues/112), [#113](https://github.com/perkthefox/mqb_contitool/issues/113)):**
  - По прошивке `FL_5F0920759E__0312_S.frf` (`5F0 920 759 E` `SW 0312` / `5F0 920 750 E` `SW 0310`) реализована функция `kombi_derive_secdata_addresses()`, детерминированно вычисляющая все RAM-адреса `.secdata` (`EEL 0x0067 / 0x0068 / 0x0069`, `immo_mode`, `Slot A / Slot B`, `S0 / S1`, `slots_flag`) из адреса таблицы `.EEL_Data` (`22 FE 30`), и исправлены смещения `KOMBI_RAM_SLOTS_FLAG_ADDR` (`0xFEDC83F9`) и `KOMBI_RAM_EEL67_ADDR` (`0xFEDC807A`).
  - Устранён баг с порчей `FD11 ID` при чтении `DataFlash` на прошивках, где `2E FD 11 08 00` отклоняется с `7F 2E 33` (`5F0 920 750 E SW 0310`): `FD11 ID` теперь извлекается через `2E FD 11 0A 02` + `2E FD 11 03/04`, а при записи дампа, сохранённого в `rc5` с битым `FD11 ID` (`3d00ffffffff000003000001000000`), `EEL 0x0063+0x02` ремонтируется автоматически.
  - Исправлено зависание стейт-машины `FD11` после незакрытого `2E FD 11 03` (`7F 2E 33` при чтении `S0 / S1` и повторной авторизации).
  - В `kombi_temporary_immo_mode0()` и `_poll_ram_immo_mode_zero()` проверка разблокировки `immo_mode == 0` переведена на аппаратный оракул `RD_tbl0[5]` (`0x02000000`), добавлен автопоиск сдвинутого NvM-блока `EEL 0x0068` (`0x004A..0x0052`) и резервный переход на `2E FD E3` (`3V0 920 711 SW 6421`, `5G1 920 958 A SW 4090 / 6420`).
  - Исправлено обучение ключей по катушке (`kombi_prepare_additive_coil_learning`) для сдвинутых `.secdata`, а в `kombi_finish_coil_key_learning()` добавлен прямой выход из застрявшего `Key mode 2-3` на уровне `SL 7`, если `2E 02E1 00 00 80 00` отклоняется приборкой.
  - Цифровые панели FPK `5G1 920 895 B` (`SW 4191`) и `3G0 920 320 B` (`SW 5176`) исключены из `is_kombi_ident()`.
- **`17 FPK_E / AID` — выделенный профиль `SW 1701` (`5F0 920 790 A` / `2G0 920 790 A`) и стабилизация USB-таймингов Level 8 ([#106](https://github.com/perkthefox/mqb_contitool/issues/106), [#108](https://github.com/perkthefox/mqb_contitool/issues/108)):**
  - По прошивке `FL_5F0920790A_1701___S.frf` добавлен точный профиль `1701` (`FPKE_1701_TEMPLATE`, `g_CurrentSecLevel = 0xFEDCA5C6`, `forged_ptr = 0xFEDCA5A5`), а `SW 5320` (`83A 920 700 D`) добавлено в подтверждённые версии ПО.
  - В цикл прямой отправки `fpke_establish_level8()` добавлено ограничение накопленного джиттера USB и минимальный интервал `1.2 мс` вокруг финальных 4 кадров перезаписи указателя CanTp.
- **`09 BCM (MPC5607B)` — пробуждение через шлюз `J533` ([#112](https://github.com/perkthefox/mqb_contitool/issues/112)):**
  - При таймауте первого `10 03` на `0x70E` через шлюз (`via_gateway=True`) автоматически отправляется wake-кадр шлюза `0x710` (`10 03`) и пакет пробуждения CAN Komfort перед повторной попыткой.

### 🇬🇧 What's New in `2.3.0-rc6` (since `2.3.0-rc5`)
- **`17 Kombi VDD (V850E2)` — deterministic `.secdata` derivation via `22 FE 30`, `FD11 ID` integrity & auto-repair, `7F 2E 33` / `7F 3D 33` fixes, and `Key mode 2-3` recovery ([#69](https://github.com/perkthefox/mqb_contitool/issues/69), [#109](https://github.com/perkthefox/mqb_contitool/issues/109), [#110](https://github.com/perkthefox/mqb_contitool/issues/110), [#111](https://github.com/perkthefox/mqb_contitool/issues/111), [#112](https://github.com/perkthefox/mqb_contitool/issues/112), [#113](https://github.com/perkthefox/mqb_contitool/issues/113)):**
  - Added `kombi_derive_secdata_addresses()` (verified against `FL_5F0920759E__0312_S.frf` for `5F0 920 759 E SW 0312` / `5F0 920 750 E SW 0310`) to compute all `.secdata` RAM mirror & LF coil buffer addresses directly from `.EEL_Data` (`22 FE 30`), and fixed `KOMBI_RAM_SLOTS_FLAG_ADDR` (`0xFEDC83F9`) and `KOMBI_RAM_EEL67_ADDR` (`0xFEDC807A`).
  - Fixed `FD11 ID` corruption during `SL 7` DataFlash reads when `2E FD 11 08 00` returns `7F 2E 33` (`5F0 920 750 E SW 0310`): `FD11 ID` is now recovered via `2E FD 11 0A 02` + `2E FD 11 03/04`, and `can_kombi_write_dflash()` automatically repairs dumps saved by `rc5` with corrupted `FD11 ID` (`3d00ffffffff000003000001000000`) when the `SL 7` key or `VIN` matches the connected cluster.
  - Eliminated unclosed `2E FD 11 03` challenge states that caused `7F 2E 33` during `S0 / S1` RAM extraction and re-authentication.
  - Switched `immo_mode == 0` unlock verification to the firmware-independent `RD_tbl0[5]` (`0x02000000`) hardware oracle, added automatic shifted NvM block probing (`0x004A..0x0052`) with `2E FD E3` fallback (`3V0 920 711 SW 6421`, `5G1 920 958 A SW 4090 / 6420`).
  - Fixed coil key learning (`kombi_prepare_additive_coil_learning`) on shifted `.secdata` layouts and added direct `SL 7` learning-mode finalization in `kombi_finish_coil_key_learning()` to cleanly exit stuck `Key mode 2-3` when `2E 02E1 00 00 80 00` is rejected.
  - Excluded FPK part numbers `5G1 920 895 B` (`SW 4191`) and `3G0 920 320 B` (`SW 5176`) from `is_kombi_ident()`.
- **`17 FPK_E / AID` — dedicated `SW 1701` profile (`5F0 920 790 A` / `2G0 920 790 A`) & Level-8 USB pacing ([#106](https://github.com/perkthefox/mqb_contitool/issues/106), [#108](https://github.com/perkthefox/mqb_contitool/issues/108)):**
  - Added dedicated profile `1701` from `FL_5F0920790A_1701___S.frf` (`FPKE_1701_TEMPLATE`, `g_CurrentSecLevel = 0xFEDCA5C6`, `forged_ptr = 0xFEDCA5A5`) and marked `SW 5320` (`83A 920 700 D`) as verified.
  - Added accumulated USB lag clamping and a `1.2 ms` minimum frame floor around the final 4 CanTp pointer-overwrite frames in `fpke_establish_level8()`.
- **`09 BCM (MPC5607B)` — J533 gateway wakeup retry ([#112](https://github.com/perkthefox/mqb_contitool/issues/112)):**
  - Added automatic `0x710` (`10 03`) gateway wake + Komfort wake burst retry when the initial `10 03` on `0x70E` times out over a gateway.

---

## 2.3.0-rc5 — 2026-11-29

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc5` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc5` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc5` (поверх `2.3.0-rc4`)
- **`17 FPK_E / AID` — поддержка `83A 920 800 B` (`SW 4310 / 4320 / 4192`), `SW 5320 / 0620`, `Extra Area` и автовосстановление сессии `10 60` ([#92](https://github.com/perkthefox/mqb_contitool/issues/92), [#95](https://github.com/perkthefox/mqb_contitool/issues/95), [#96](https://github.com/perkthefox/mqb_contitool/issues/96), [#97](https://github.com/perkthefox/mqb_contitool/issues/97), [#98](https://github.com/perkthefox/mqb_contitool/issues/98), [#99](https://github.com/perkthefox/mqb_contitool/issues/99), [#100](https://github.com/perkthefox/mqb_contitool/issues/100), [#102](https://github.com/perkthefox/mqb_contitool/issues/102)):**
  - Проверены по `.frf` и добавлены в маршрутизацию профилей **`83A 920 800 B` (`SW 4310 / 4320`, а также `41xx/42xx/43xx` → профиль `4320`)**, **`83A 920 700 D` (`52xx/53xx/54xx` → профиль `5400`)** и **`17A 920 790 / 890` (`06xx` → профиль `0640`)**.
  - В `validate_fpke_extra_area()` поддержаны дампы `Extra Area` с калибровочным префиксом `5A A5 A5 5A` и нулевым полем вектора сброса `0x60..0x6F` (`5E0 920 790 A SW 1711`, `3VD 920 790 SW 1710`).
  - В `0x23` / `0x3D` добавлено автоматическое восстановление сессии `10 03 → 10 60` при `NRC 0x7F` (`7F 23 7F` / `7F 3D 7F` после таймаута S3 во время подготовки записи `DataFlash`).
  - Проверка сторонних панелей (JCI `EV_DashBoardJCIMQBAB`, Bosch `BVX`) выполняется **до** запуска RAM-моста `J533`; при отказе `27 03 → 7F 27 11` (FPK Basic `3G0 920 320 F`) и на ограниченных клонах VAS 6154A (`RawMode со стартом через ISO-TP`) сразу выводится понятное объяснение.
- **`17 Kombi VDD (V850E2)` — стабильная запись `DataFlash` и извлечение `S0/S1` на прошивках со смещённым ОЗУ и `SW 2210` ([#91](https://github.com/perkthefox/mqb_contitool/issues/91), [#93](https://github.com/perkthefox/mqb_contitool/issues/93), [#94](https://github.com/perkthefox/mqb_contitool/issues/94), [#101](https://github.com/perkthefox/mqb_contitool/issues/101), [#107](https://github.com/perkthefox/mqb_contitool/issues/107)):**
  - Сохраняется найденный адрес буфера `NvM staging` (`0xFEDD5708` на `SW 6420 / 6421`) между чтением и записью с автокоррекцией по `CRC-32`, что устраняет ложную ошибку несовпадения `FD11 ID` при записи.
  - В `_poll_ram_immo_mode_zero()` / `_poll_ram_immo_mode_restored()` при смещённом `.secdata` (`0xFF` на `5F0 920 750 E`, `0x19` на `5G1 920 958 A`) автоматически включается режим `auto_discovered_ram` с проверкой `staging_addr + 0x49`, а при `7F 3D 33` при записи выполняется резервная разблокировка через `2E FD E3`.
  - В `_stage_eel63()` добавлена прямая подгрузка `2E FD 11 08 00` и увеличено ожидание таймера `FD11` до 35 с; для ранних прошивок `SW 22xx` (`5F0 920 861 SW 2210`) выбрана дельта `SA1 +0x4E87` с автоматическим перебором `0x4E87 / 0xB80B` при `7F 27 35`.
- **`13 ACC Radar (MRR1Plus / MRRevo14F)` — автопоиск подшины моста `J533` и безопасное чтение `Gen 2` ([#76](https://github.com/perkthefox/mqb_contitool/issues/76), [#88](https://github.com/perkthefox/mqb_contitool/issues/88), [#89](https://github.com/perkthefox/mqb_contitool/issues/89), [#103](https://github.com/perkthefox/mqb_contitool/issues/103), [#105](https://github.com/perkthefox/mqb_contitool/issues/105)):**
  - В `_managed_mrr_session()` добавлены пробуждение `0x3C0` (`KL15`) после запуска моста `J533`, автоматический поиск подшины радара (`ch2 → ch0 → ch1 → ch5` с кэшированием) и откат на нативную маршрутизацию `UDS + XCP` приложения `J533`.
  - На радарах `Gen 2` (`MPC5675K`: `0682`, `X720`, `0771`, `0780`) для чтения памяти и ключей используется безопасный стандартный `XCP UPLOAD` без перенаправления указателя `0x40000048`, что исключает перезагрузку радара на `fc00` через `SLCAN` / `D-PDU`.

### 🇬🇧 What's New in `2.3.0-rc5` (since `2.3.0-rc4`)
- **`17 FPK_E / AID` — `83A 920 800 B` (`SW 4310 / 4320 / 4192`), `SW 5320 / 0620`, `Extra Area` & `10 60` session recovery ([#92](https://github.com/perkthefox/mqb_contitool/issues/92), [#95](https://github.com/perkthefox/mqb_contitool/issues/95), [#96](https://github.com/perkthefox/mqb_contitool/issues/96), [#97](https://github.com/perkthefox/mqb_contitool/issues/97), [#98](https://github.com/perkthefox/mqb_contitool/issues/98), [#99](https://github.com/perkthefox/mqb_contitool/issues/99), [#100](https://github.com/perkthefox/mqb_contitool/issues/100), [#102](https://github.com/perkthefox/mqb_contitool/issues/102)):**
  - Verified **`83A 920 800 B` (`SW 4310 / 4320`)** from `.frf` and expanded profile detection for `83A` `41xx/42xx/43xx` → `4320`, `83A` `52xx/53xx/54xx` → `5400`, and `17A` `06xx` → `0640`.
  - Accepted `5A A5 A5 5A`-trimmed `Extra Area` dumps with zeroed `0x60..0x6F` reset-vector fields (`5E0 920 790 A SW 1711`, `3VD 920 790 SW 1710`).
  - Added automatic `10 03 → 10 60` session recovery on `NRC 0x7F` (`7F 23 7F` / `7F 3D 7F`) after S3 timeout during `DataFlash` write preparation.
  - Moved non-Continental cluster detection (JCI `EV_DashBoardJCIMQBAB`, Bosch `BVX`) before J533 RAM-bridge startup, added clear diagnostics on `27 03 → 7F 27 11` (FPK Basic `3G0 920 320 F`), and surfaced gateway bridge limitations on primed-RawMode VAS 6154A adapters during targeted scans.
- **`17 Kombi VDD (V850E2)` — reliable `DataFlash` writes & `S0/S1` extraction on shifted RAM layouts and `SW 2210` ([#91](https://github.com/perkthefox/mqb_contitool/issues/91), [#93](https://github.com/perkthefox/mqb_contitool/issues/93), [#94](https://github.com/perkthefox/mqb_contitool/issues/94), [#101](https://github.com/perkthefox/mqb_contitool/issues/101), [#107](https://github.com/perkthefox/mqb_contitool/issues/107)):**
  - Persisted auto-discovered `NvM staging` addresses (`0xFEDD5708` on `SW 6420 / 6421`) across read/write sessions with `CRC-32` auto-relocation, eliminating false `FD11 ID` mismatches during writes.
  - Auto-enabled `auto_discovered_ram` in `_poll_ram_immo_mode_zero()` / `_poll_ram_immo_mode_restored()` when static `.secdata` reads out-of-range values (`0xFF` / `0x19`), with automatic `2E FD E3` fallback on `7F 3D 33` writes.
  - Added direct `2E FD 11 08 00` staging and 35 s FD11 timer wait, mapped early `SW 22xx` (`5F0 920 861 SW 2210`) to `SA1 +0x4E87`, and added automatic `0x4E87 / 0xB80B` fallback on `7F 27 35`.
- **`13 ACC Radar (MRR1Plus / MRRevo14F)` — J533 sub-bus auto-discovery & safe `Gen 2` XCP reads ([#76](https://github.com/perkthefox/mqb_contitool/issues/76), [#88](https://github.com/perkthefox/mqb_contitool/issues/88), [#89](https://github.com/perkthefox/mqb_contitool/issues/89), [#103](https://github.com/perkthefox/mqb_contitool/issues/103), [#105](https://github.com/perkthefox/mqb_contitool/issues/105)):**
  - Added `0x3C0` (`KL15`) wakeup burst after J533 bridge startup, automatic J533 sub-bus discovery (`ch2 → ch0 → ch1 → ch5`, cached per port), and fallback to native J533 Application-mode `UDS + XCP` routing.
  - Switched `Gen 2` (`MPC5675K`: `0682`, `X720`, `0771`, `0780`) reads to safe standard `XCP UPLOAD` without redirecting OS pointer `0x40000048`, preventing `fc00` watchdog resets over `SLCAN` / `D-PDU`.

---

## 2.3.0-rc4 — 2026-11-28

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc4` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc4` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc4` (поверх `2.3.0-rc3`)
- **`17 FPK_E / AID` — поддержка 5 новых прошивок `.frf` и защита сессии ([#67](https://github.com/perkthefox/mqb_contitool/issues/67), [#68](https://github.com/perkthefox/mqb_contitool/issues/68), [#74](https://github.com/perkthefox/mqb_contitool/issues/74), [#79](https://github.com/perkthefox/mqb_contitool/issues/79), [#80](https://github.com/perkthefox/mqb_contitool/issues/80), [#81](https://github.com/perkthefox/mqb_contitool/issues/81), [#85](https://github.com/perkthefox/mqb_contitool/issues/85)):**
  - Добавлены RAM-профили, 8192-байтные шаблоны и базы `.secdata` для **`83A 920 700 B (SW 4320)`**, **`83A 920 700 D (SW 5400)`**, **`17A 920 790 (SW 0510)`**, **`17A 920 790 A (SW 1651)`** и **`5F0 920 790 (SW 0640)`**.
  - Поддержаны дампы `Extra Area` с заводским префиксом `5A A5 A5 5A`, добавлена блокировка на панелях Bosch Virtual Cockpit (`FAZIT BVX-...`, `EV_DashBoardFPKAU`), повтор инициализации `0x1BFCA2EC` через мост `J533` и автоматический `ECUReset` при ошибке верификации `CFlash[0:16]`.
- **`09 BCM (MPC5607B)` — исправление адресов ключей `dd_0273` / `bq_0212` / `ea_0511` и очереди `Job 3` ([#66](https://github.com/perkthefox/mqb_contitool/issues/66), [#72](https://github.com/perkthefox/mqb_contitool/issues/72), [#82](https://github.com/perkthefox/mqb_contitool/issues/82), [#83](https://github.com/perkthefox/mqb_contitool/issues/83), [#86](https://github.com/perkthefox/mqb_contitool/issues/86), [#87](https://github.com/perkthefox/mqb_contitool/issues/87)):**
  - Исправлены адреса `gfa_working_addr`, `ika_working_addr` и `common_key_addr` для профилей `dd_0273` (`5Q0 937 084 DD / CG / 085 B`, `SW 0273`), `bq_0212` (`5Q0 937 084 BQ / BC`, `SW 0212`) и `ea_0511`.
  - Приоритет слота `queue[0]` для `Job 3` выровнен со штатной таблицей дескрипторов (`prio = 0x00`), исправлены шаблон пустых слотов (`FFFFFF0000000000`), сброс байта блокировки `selected_queue + 1` и тайминги ISO-TP (`8 мс` CF + пауза `50 мс` перед `80 01`).
  - Добавлено распознавание блоков Bosch BCM (`EV_BodyContrModul1UDSBosc`, `FAZIT ZSC-...`) с блокировкой XCP-операций Continental.
- **`17 Kombi VDD (V850E2)` — обработка `NRC 0x33` после `SA1` и динамической разметки ОЗУ ([#63](https://github.com/perkthefox/mqb_contitool/issues/63), [#71](https://github.com/perkthefox/mqb_contitool/issues/71), [#73](https://github.com/perkthefox/mqb_contitool/issues/73), [#77](https://github.com/perkthefox/mqb_contitool/issues/77), [#84](https://github.com/perkthefox/mqb_contitool/issues/84)):**
  - Корректный обход отказа `7F 23 33` при чтении ОЗУ после `SA1` и работа на прошивках со смещённой разметкой `.secdata` (`auto_discovered_ram=True`).
- **`13 ACC MRR`, `19 J533` и транспорт `gs_usb` / `slcan` ([#55](https://github.com/perkthefox/mqb_contitool/issues/55), [#75](https://github.com/perkthefox/mqb_contitool/issues/75), [#76](https://github.com/perkthefox/mqb_contitool/issues/76)):**
  - В релизные сборки добавлены `pyusb` и `gs_usb` с диагностикой выбора `gs_usb` vs `slcan` (`COMx`); усилен контроль последовательности CF-кадров ISO-TP (`STmin = 1 мс` на `slcan`) и повтор загрузчика `J533`; на `13 MRR` минимизировано окно перехвата `0x40000048` и отключён поток `0x6F1` на `dpdu`.

### 🇬🇧 What's New in `2.3.0-rc4` (since `2.3.0-rc3`)
- **`17 FPK_E / AID` — 5 new `.frf` firmware profiles & session recovery ([#67](https://github.com/perkthefox/mqb_contitool/issues/67), [#68](https://github.com/perkthefox/mqb_contitool/issues/68), [#74](https://github.com/perkthefox/mqb_contitool/issues/74), [#79](https://github.com/perkthefox/mqb_contitool/issues/79), [#80](https://github.com/perkthefox/mqb_contitool/issues/80), [#81](https://github.com/perkthefox/mqb_contitool/issues/81), [#85](https://github.com/perkthefox/mqb_contitool/issues/85)):**
  - Added full RAM profiles, 8192-byte templates, and `.secdata` bases for **`83A 920 700 B (SW 4320)`**, **`83A 920 700 D (SW 5400)`**, **`17A 920 790 (SW 0510)`**, **`17A 920 790 A (SW 1651)`**, and **`5F0 920 790 (SW 0640)`**.
  - Added support for `5A A5 A5 5A`-prefixed `Extra Area` dumps, Bosch Virtual Cockpit detection (`FAZIT BVX-...`, `EV_DashBoardFPKAU`), `0x1BFCA2EC` arming retry across the `J533` bridge, and automatic `ECUReset` recovery on failed `CFlash[0:16]` verification.
- **`09 BCM (MPC5607B)` — fixed `dd_0273` / `bq_0212` / `ea_0511` key RAM addresses & `Job 3` scheduling ([#66](https://github.com/perkthefox/mqb_contitool/issues/66), [#72](https://github.com/perkthefox/mqb_contitool/issues/72), [#82](https://github.com/perkthefox/mqb_contitool/issues/82), [#83](https://github.com/perkthefox/mqb_contitool/issues/83), [#86](https://github.com/perkthefox/mqb_contitool/issues/86), [#87](https://github.com/perkthefox/mqb_contitool/issues/87)):**
  - Corrected `gfa_working_addr`, `ika_working_addr`, and `common_key_addr` in `dd_0273` (`5Q0 937 084 DD / CG / 085 B`, `SW 0273`), `bq_0212` (`5Q0 937 084 BQ / BC`, `SW 0212`), and `ea_0511`.
  - Aligned `queue[0]` `Job 3` priority with the stock descriptor table (`prio = 0x00`), fixed empty slot initialization (`FFFFFF0000000000`), cleared the `selected_queue + 1` re-entrancy byte, and tuned ISO-TP pacing (`8 ms` CF + `50 ms` gap before `80 01`).
  - Added Bosch BCM detection (`EV_BodyContrModul1UDSBosc`, `FAZIT ZSC-...`) to block Continental XCP operations.
- **`17 Kombi VDD (V850E2)` — `NRC 0x33` handling after `SA1` and dynamic RAM layouts ([#63](https://github.com/perkthefox/mqb_contitool/issues/63), [#71](https://github.com/perkthefox/mqb_contitool/issues/71), [#73](https://github.com/perkthefox/mqb_contitool/issues/73), [#77](https://github.com/perkthefox/mqb_contitool/issues/77), [#84](https://github.com/perkthefox/mqb_contitool/issues/84)):**
  - Handled `7F 23 33` on memory reads after `SA1` and skipped static `.secdata` address checks when `auto_discovered_ram=True`.
- **`13 ACC MRR`, `19 J533` & `gs_usb` / `slcan` transport ([#55](https://github.com/perkthefox/mqb_contitool/issues/55), [#75](https://github.com/perkthefox/mqb_contitool/issues/75), [#76](https://github.com/perkthefox/mqb_contitool/issues/76)):**
  - Bundled `pyusb` and `gs_usb` in standalone builds with `gs_usb` vs `slcan` (`COMx`) validation, added ISO-TP CF sequence checking (`STmin = 1 ms` on `slcan`) with `J533` loader retry, and minimized the `13 MRR` `0x40000048` hook window while disabling `0x6F1` fast streaming on `dpdu`.

---

## 2.3.0-rc3 — 2026-11-27

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc3` — тестовая сборка ветки `2.3.0`, не основной релиз.**
> Для повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Все изменения ветки `2.3.0` и чеклист обкатки отслеживаются в **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.
>
> **🇬🇧 Release Candidate `2.3.0-rc3` — preview build of the `2.3.0` branch, not the stable release.**
> For daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**. Full `2.3.0` tracking and stabilization checklist live in **[PR #58](https://github.com/perkthefox/mqb_contitool/pull/58)**.

### 🇷🇺 Что нового в `2.3.0-rc3` (поверх `2.3.0-rc1`)
- **`17 FPK_E` vs `17 Kombi VDD` — исправлена маршрутизация панелей `EV_DashBoardVDDMQBA0` ([#60](https://github.com/perkthefox/mqb_contitool/issues/60), [#61](https://github.com/perkthefox/mqb_contitool/issues/61)):**
  - Цифровые приборные панели `RH850 FPK_E` с ODX `EV_DashBoardVDDMQBA0` и `F197 = KOMBI` (включая `5F0 920 790 A SW 1701` и `565 920 790 C SW 4300`, а также всё семейство `*920790*` / `83A920700*`) больше не перехватываются обработчиком `V850E2 Kombi VDD` (что приводило к `7F 23 33` по `0xFEDD5530`), а корректно открываются как `17 FPK_E`.
  - Аналоговые `V850E2 Kombi VDD` (`EV_DashBoardVDDMQBAB`, `6P0 920 740 A`, `5F0 920 863` и др.) сохраняют маршрутизацию в `17 Kombi VDD` даже при пропущенном `F187`.
- **`17 Kombi VDD (V850E2)` — универсальный автопоиск `SL 7` в RAM на неизвестных версиях ПО (`6P0 920 740 A SW 1422`, `5F0 920 863 SW 6420` [#62](https://github.com/perkthefox/mqb_contitool/issues/62)):**
  - Если по адресам известных профилей (`0xFEDD5530` / `0xFEDD2480`) проверка `CRC-32` ключа `FD11 Supplier Level 7` не сходится, ContiTool автоматически сканирует `V850E2 RAM` (`0xFEDD0000..0xFEDFFFFF` / `0xFEDC0000..0xFEDD0000`) чанками по `500 Б` (с обходом защищённых областей по `128 Б`), находит смещённый буфер `NvM staging` и 20-байтную запись `SL 7` (`[16B ключ || 4B CRC-32]`), отличает ключ `L0..6` (`+0x14`) от `SL 7` (`+0x28`), и проверяет заголовок NvM-менеджера на `staging - 8`.
  - После входа в `SL 7` запрашивается штатный **`DID 22 FE 30`** и из CodeFlash автоматически вычитывается актуальная таблица размеров блоков `EEL` (`n_blocks` и размер каждого блока) вместе с реальным адресом таблицы физических смещений в RAM.
  - Парсеры `Dflash.bin` / `EelLogical.bin` (`kombi_eel_layout`, `unpack_kombi_logical_eel`, `is_kombi_dflash`, `detect_kombi_files`) переведены на прямое сканирование активных DRP-слотов EEL T01 с жёстким разделением 64 КБ дампов `FPK_E` (`162`/`235` ID, `ID 1 = 252 Б`, `.FBL_RSAKEY`) и динамических дампов `Kombi VDD` (до `155` ID); на непроверенных SW с автонайденным RAM чтение остаётся строго **read-only**.
- **`19 J533` RAM-мост и `13 ACC MRR` ([#59](https://github.com/perkthefox/mqb_contitool/issues/59)):**
  - Маски аппаратного фильтра `RSCAN0 GAFLM` в RAM-мосте выровнены под заводскую прошивку `3Q0 907 530` (`RTRM=0`: `0x800007FF` для 11-бит и `0x9FFFFFFF` для 29-бит); апплет по умолчанию без фильтра остался побайтно неизменным.
  - Если радар `13 ACC` молчит за RAM-мостом `ch3 ↔ ch2`, ошибка теперь явно подсказывает проверить подключение к **Extended CAN `ch2` (J533 T20 Pin 7 CAN-L / Pin 17 CAN-H)**, а не к `Komfort (Pin 5 / 15)` или `Antrieb (Pin 6 / 16)`.
- **Автообновления:** добавлена поддержка буквенных хотфиксов у релиз-кандидатов (`-rc1a`, `-rc2a` и т. д.) с сохранением строгой изоляции каналов `stable` и `candidate`.

### 🇬🇧 What's New in `2.3.0-rc3` (since `2.3.0-rc1`)
- **`17 FPK_E` vs `17 Kombi VDD` — fixed `EV_DashBoardVDDMQBA0` cluster routing ([#60](https://github.com/perkthefox/mqb_contitool/issues/60), [#61](https://github.com/perkthefox/mqb_contitool/issues/61)):**
  - RH850 `FPK_E` virtual clusters reporting `F19E = EV_DashBoardVDDMQBA0` and `F197 = KOMBI` (including `5F0 920 790 A SW 1701`, `565 920 790 C SW 4300`, and all `*920790*` / `83A920700*` part families) are no longer hijacked by the V850E2 `Kombi VDD` handler (which caused `7F 23 33` at `0xFEDD5530`) and now route cleanly to `17 FPK_E`.
  - Analog V850E2 `Kombi VDD` clusters (`EV_DashBoardVDDMQBAB`, `6P0 920 740 A`, `5F0 920 863`, etc.) continue to route to `17 Kombi VDD`, even when `F187` is absent.
- **`17 Kombi VDD (V850E2)` — universal RAM auto-discovery for `SL 7` on unverified SW revisions (`6P0 920 740 A SW 1422`, `5F0 920 863 SW 6420` [#62](https://github.com/perkthefox/mqb_contitool/issues/62)):**
  - When the primary known profile address (`0xFEDD5530` / `0xFEDD2480`) fails `CRC-32` validation, ContiTool automatically checks the alternate known address and scans V850E2 RAM (`0xFEDD0000..0xFEDFFFFF` / `0xFEDC0000..0xFEDD0000`) in 500-byte chunks (with 128-byte fallback around protected holes), locating the shifted NvM staging buffer and 20-byte `SL 7` record (`[16B key || 4B LE CRC-32]`), disambiguating `L0..6` (`+0x14`) vs `SL 7` (`+0x28`), and validating the 8-byte NvM state header at `staging - 8`.
  - Once at `SL 7`, ContiTool queries **`DID 22 FE 30`** and reads the live CodeFlash EEL descriptor table to auto-adapt `n_blocks`, per-block byte sizes, and the live RAM physical offset table address.
  - `Dflash.bin` / `EelLogical.bin` parsers (`kombi_eel_layout`, `unpack_kombi_logical_eel`, `is_kombi_dflash`, `detect_kombi_files`) now scan active EEL T01 DRPs directly with strict separation between 64 KiB `FPK_E` pools (`162`/`235` IDs, `ID 1 = 252 B`, `.FBL_RSAKEY`) and dynamic `Kombi VDD` pools (up to `155` IDs); reads on unverified SW revisions stay strictly **read-only**.
- **`19 J533` RAM-bridge & `13 ACC MRR` ([#59](https://github.com/perkthefox/mqb_contitool/issues/59)):**
  - Aligned J533 RAM-bridge `RSCAN0 GAFLM` filter masks with stock `3Q0 907 530` firmware (`RTRM=0`: `0x800007FF` std / `0x9FFFFFFF` ext), keeping default unfiltered bridge applets byte-identical.
  - Added clear bench wiring guidance pointing to **Extended CAN `ch2` (J533 T20 Pin 7 CAN-L / Pin 17 CAN-H)** vs `Komfort (Pin 5 / 15)` and `Antrieb (Pin 6 / 16)` when `13 ACC MRR` does not reply behind the `ch3 ↔ ch2` RAM bridge.
- **Updater:** added support for letter-suffixed RC hotfixes (`-rc1a`, `-rc2a`, etc.) while keeping `stable` and `candidate` channel isolation intact.

---

## 2.3.0-rc1 — 2026-11-27

> [!WARNING]
> **🇷🇺 Релиз-кандидат `2.3.0-rc1` — тестовая сборка, не основной релиз.**
>
> ContiTool вырос из утилиты для одного шлюза `19 J533` в единый инструмент на **шесть ЭБУ VAG MQB** (`19 J533`, `17 FPK_E / AID`, `17 Kombi VDD`, `09 BCM`, `13 ACC MRR`, `2B ELV`). Обновление огромное, значительная часть механизмов собиралась по реверсу и ещё не обкатана на всех ревизиях железа и адаптеров.
>
> - **Что-то может не работать, вести себя криво, отваливаться на отдельных версиях ПО/адаптеров или вообще быть сломано.**
> - **Только на столе со стабилизированным питанием — и всегда с полным бэкапом до любых записей.**
> - Для спокойной повседневной работы со шлюзом `19 J533` оставайтесь на стабильном **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**.
> - Поймали баг? Откройте **[GitHub Issue](https://github.com/perkthefox/mqb_contitool/issues)** и приложите архив из кнопки **«Создать отчёт…»** — секретные ключи, `VIN` и `FAZIT` теперь вырезаются автоматически, если не отмечена галочка дампов.
>
> ---
>
> **🇬🇧 Release Candidate `2.3.0-rc1` — early preview build, not the stable release.**
>
> ContiTool has grown from a single-ECU `19 J533` tool into a unified bench workbench for **six VAG MQB ECUs** (`19 J533`, `17 FPK_E / AID`, `17 Kombi VDD`, `09 BCM`, `13 ACC MRR`, `2B ELV`). This is a massive leap with lots of fresh reverse-engineered code that has not seen every hardware/software revision yet.
>
> - **Things may fail, misbehave, choke on specific firmware/adapters, or be outright broken.**
> - **Bench use on a regulated power supply only — always save a full backup before writing anything.**
> - For rock-solid daily `19 J533` gateway work, stay on stable **[`v2.2.1a`](https://github.com/perkthefox/mqb_contitool/releases/latest)**.
> - Hit a bug? Open a **[GitHub Issue](https://github.com/perkthefox/mqb_contitool/issues)** with a **Problem Report** archive (keys, `VIN`, and `FAZIT` are automatically redacted whenever dumps are unchecked).

### Что внутри `2.3.0-rc1` / ECU Matrix

| Адрес | Блок / ECU | MCU | Подтверждённые ПО | Адаптеры (на столе и через `19 J533`) |
| :---: | :--- | :--- | :--- | :--- |
| **`19`** | **J533 Gateway** (`3Q0 907 530`, `8S0 907 468`) | Renesas `RH850/F1L` | Все Continental `3Q0`/`8S0` | `CANable` / `SLCAN` / `candleLight` · `VAS 6154 / VNCI` · `J2534` |
| **`17`** | **FPK_E / AID** (`83A`, `5E0`, `5NA`, `3G0`) | Renesas `RH850/D1M2A` | `SW 83A (6181)`, `1701`, `1703`, `1711` | **Напрямую (`T18`):** `CANable` / `SLCAN` / `candleLight` *(поток level 8 = `0.35 мс/кадр`)*<br>**Через мост `19 J533`:** также `VAS 6154 / VNCI` *(шлюз шлёт burst сам — `BURST-GO`)* |
| **`17`** | **Kombi VDD** (`EV_DashBoardVDDMQBAB`) | Renesas `V850E2/Dx4` | `5NA 920 740 B (0310)`, `8V0 920 860 E (2220)` | `CANable` / `SLCAN` / `candleLight` · `VAS 6154 / VNCI` · `J2534` *(напрямую и через любой шлюз)* |
| **`09`** | **BCM MQBAB** (Continental) | Renesas `RH850` | `SW 0173`, `0175`, `0212`, `0253` (`5Q0 937 084 BL/BQ/CJ/CG` и др.) | `CANable` / `SLCAN` / `candleLight` · `VAS 6154 / VNCI` *(полный RawMode, прямо и через мост `J533`)*¹ |
| **`13`** | **ACC Radar MRRevo14F** (`3QF` / `5Q0`) | NXP `MPC5674K` / `MPC5675K` | Gen1 / Gen2 (`0130`, `0192`, `0196`, `0272`, `0780` и др.) | `CANable` / `SLCAN` / `candleLight` · `VAS 6154 / VNCI` *(полный RawMode, прямо и через мост `J533`)*¹ |
| **`2B`** | **ELV / J764** (`5Q0` / `3Q0`) | Renesas `RH850/F1L` | Стенд: UDS + `32 КБ DataFlash` (`0x1BFD8A0B/0A`) | UDS: любой; `32 КБ DataFlash`: `CANable` / `SLCAN` / `candleLight` · `VAS 6154 / VNCI` *(полный RawMode, прямо и через мост `J533`)*¹ |

> ¹ *29-битный TX в D-PDU RawMode (`TxFlag 0x100`) собран по реверсу DLL `27.2` и ещё не подтверждён на живом VNCI. Обычный 11-битный UDS работает на любом адаптере; если ваш VNCI не пропустит 29-битные XCP/WFS/ELV-кадры — используйте `CANable / candleLight`.*

---

### 🇷🇺 Новое в `2.3.0-rc1`

#### `17 FPK_E / AID` — Цифровые приборные панели (Continental RH850/D1M2A)
- **Бесключевой доступ level 8 и полная вычитка по CAN:** `SW 83A (6181)`, `SW 1701 (5NA920790D)`, `SW 1703`, `SW 1711 (5E0920790A)`. Автоопределение профиля по `F187`/`F189` + стеку, чтение всех 5 областей (`DataFlash 64 КБ`, `Extra Area 256 Б` + проверка `IDAUTH`, включая незаблокированные `Extra Area`, `UFlash 32 КБ`, `BFlash 96 КБ`, `CodeFlash 2 МБ`), быстрый стрим `0x6F1` с откатом на `UDS 0x23` и переживанием фоновой записи `R_EEL_Handler`.
- **Аппаратный RV40F FACI Blank-Check (`0x71`) при чтении `DataFlash`:** при чтении и контрольном readback ContiTool прогоняет аппаратный Blank-Check по всем 64 КБ (с контролем `VB_head` против фоновой активности `R_EEL_Handler`) и заменяет шум плавающего затвора в пустых ячейках на честный `0xFF`. Сохранённый `Dflash.bin` теперь безопасен не только для записи через ContiTool, но и для прямой заливки программатором (`VVDI Prog`, `Multiprog`, `UPA`, `Orange5`).
- **Умная запись `DataFlash` по CAN + `SWRESA`:** безстирательное дописывание `smart_eel_append` (`0` стираний), `smart_tail_update`, `full_blank_checked_diff`, защита от случайной заливки чужого `FD11` или дампа `Kombi VDD` и безопасный порядок стирания на переиспользуемых виртуальных блоках.
- **Офлайн-редактор `EEL T01` и перенос иммо A→B:** правка `VIN`, пробега (голосование + нормализация чётности), кодировки `0x0600`, `PowerClass`, маски партнёров, `KESSY`, ключей `K_c`, `IKA/CP`, `K_ffb`, транспондеров; перенос донора **A→B** (в том числе с аналоговой `17 Kombi VDD`).
- **Обучение ключей через штатную катушку LF:** извлечение живых `S0/S1` из ОЗУ приборки при поднесении рабочего ключа, **добавление нового ключа без стирания старых (режим 5)** и классический цикл `2E 02F7` → `40 00` → `80 00` с автосохранением флага `KESSY`.
- **Инженерный загрузчик `FBL RSA` и стендовое управление:** анализ `BOLO` / `.FBL_RSAKEY`, замена ключа RSA-1024 в `DataFlash`, офлайн-патч `BOLO`, подпись ODX, плюс стендовая панель (`KL15`, симуляция скорости/оборотов/температуры, кнопки MFL, DTC).

#### `17 Kombi VDD` — Приборные панели VDO/VDD (V850E2/Dx4, `EV_DashBoardVDDMQBAB`)
- **Отдельный рабочий стол и CLI (`contitool kombi ...`)**, полностью разведённые с RH850 `FPK_E` — никакой путаницы форматов.
- **Подтверждённые платформы:** `5NA 920 740 B (SW 0310, 132 блока EEL)` и `8V0 920 860 E (SW 2220, 130 блоков EEL, подтверждённый 75-байтный EEL 0x0068)`.
- **`FD11 SL 7` без лишней боли:** работа по известному/кэшированному ключу или извлечение через `10 4F + SA1` со **встроенным сбросом таймера задержки `7F 27 37`** (`+0x62EF` → `27 04 00 00 62 EF`). Работает по чистому 11-битному UDS как напрямую на столе (`CANable`, `VAS 6154 / VNCI`, `J2534`), так и через любой шлюз.
- **Чтение/запись EEL, катушка LF и перенос A→B:** безопасное временное переключение `immo_mode = 0` с проверкой CRC-32 всех подблоков и гарантированным восстановлением, нативное извлечение `S0/S1` из ОЗУ, аддитивное обучение ключей в режиме 5 и перенос донора A→B.

#### `09 BCM` — Бортовая сеть Continental MQBAB
- **Рабочий стол и CLI (`contitool bcm ...`):** паспорт, статус, DTC и чтение ключей `GFA`, `IKA`, `K_ffb` для `SW 0173`, `0175`, `0212`, `0253` (`5Q0 937 084 BL / BQ / CJ / CG` и др.).
- **Страховка при чтении ключей:** проверка профиля по штатному UDS **до запуска моста J533**, обязательный Fail-closed бэкап и восстановление пультов ДУ (`FFB` / `K_ffb`) во время чтения `GFA`, скрытие ключей в логах.
- **Адаптация пультов ДУ (`FFB`):** ручная запись/очистка слотов (частота 315/433/434/868 МГц, счётчик) и **автоматический перенос данных ДУ из дампа или прямо с приборки `FPK_E` / `Kombi VDD`**.

#### `13 ACC MRR` — Радар Bosch MRRevo14F (`3QF` / `5Q0`)
- **Рабочий стол и CLI (`contitool mrr ...`):** паспорт, статус, DTC, чтение и запись `DFlash` (FEE) и `CFlash` по XCP / быстрым SRAM-драйверам с проверкой контрольных сумм секторов до и после записи.
- **Защита компонентов и `SWaP`:** чтение/запись `GFA`/`IKA`, сброс счётчика CP, **отключение CP** и **активация `SWaP` (Gen1 / Gen2)** с возвратом в заводской сток.
- **Прошивка `FRF` / `ODX`:** встроенный расшифровщик `FRF`, проверка совместимости и защищённая от прерывания секция стирания/записи.

#### `2B ELV` — Блокиратор руля J764 (RH850/F1L)
- **Рабочий стол и CLI (`contitool elv ...`):** паспорт, статус, DTC, чтение 32 КБ `DataFlash` (`0x1BFD8A0B/0A`), оффлайн-разбор и редактирование пула `EeeLib` (с проверкой тройных копий CRC).
- **Привязка и обнуление:** адаптация по `2E 02E2` или прямо из дампа приборки (`FPK_E` / `Kombi`), обнуление (`virginize`), сброс `IDAC` и проверка загрузчика `31 01 02 03` + многофреймовый ISO-TP WFS5 с автовосстановлением `idac_state`.

#### Сканер шины, прозрачный RAM-мост `19 J533` и `openpdu`
- **Мультиблочный интерфейс и сканер шины:** новый стартовый экран `3×2` с режимом «Шина целиком», экран топологии **«Шина CAN»** с найденным шлюзом и ведомыми ЭБУ, переключение открытых блоков в шапке и автотаргетинг CAN-терминала.
- **Прозрачный RAM-мост `J533CanBridge`:** проброс `ch3 Diag CAN ↔ ch0 Komfort / ch1 Ext / ch2 Drive` с аппаратным фильтром `RSCAN0 GAFL`, поддержкой **VAS 6154 / VNCI** (полный RawMode) и генератором **`BURST-GO`** на стороне шлюза для бесключевого level 8 на `FPK_E`.
- **Прямой `VAS 6154 / VNCI` для ведомых блоков:** сняты лишние ограничения на прямое подключение через `VNCI / D-PDU` для `17 Kombi VDD`, `09 BCM`, `13 ACC MRR` и `2B ELV` (включая стендовое пробуждение по CAN).
- **Экспериментальный пакет `openpdu`:** кроссплатформенный TCP-клиент протокола VAS 6154 (порт `4500`, без проприетарного драйвера D-PDU — работает на macOS и Linux; в GUI пока не подключён).

#### Приватность, стабильность и аудит (640+ автотестов)
- **Окно «Настройки» и каналы автообновлений (`stable` / `candidate`):** выбор канала обновлений прямо в интерфейсе (с жёсткой изоляцией каналов — стабильные и старые версии никогда не поймают кандидат-релиз, а релиз-кандидаты автоматически переходят на финальный релиз после выхода).
- **Автоопределение языка системы и выбор языка на стартовом предупреждении:** при первом запуске ContiTool автоматически выбирает русский язык, если язык ОС — русский, и английский для всех остальных языков; прямо в стартовом окне предупреждения появился переключатель **`RU | EN`**, чтобы можно было сменить язык до принятия условий (выбор запоминается).
- **Безопасный «Отчёт о проблеме»:** при снятой галочке «Приложить дампы» из логов и JSON автоматически вырезаются ключи (`IKA`, `GFA`, `K_ffb`, `K_c`, `K_5`, `S0`, `S1`, `IDCODE`), `VIN` и `FAZIT`, а файлы с ключами и трассами не попадают в архив.
- **Ускорение J2534 и стабильность транспорта:** убрана задержка 250 мс на каждый UDS-кадр в `J2534Bus`, усилена проверка префиксов UDS, защищён аппаратный ISO-TP на `nonraw` D-PDU, усилены RH850-апплеты (`PSW.ID | PSW.NP`, раздельный вход/выход FACI P/E).
- **Надёжность GUI:** защита всех фоновых коллбэков при переключении/закрытии экранов, подтверждения перед записью `BCM FFB` и `FPK_E 2E 02F7`, запрет случайного закрытия окна посреди CAN-операции.

#### На что обратить внимание при тестировании `2.3.0-rc1`
- Не все ревизии ПО/железа новых блоков ещё прошли живой стенд — для неподтверждённых пар `PN + SW` программа показывает жёлтое предупреждение.
- Механизмы `BURST-GO` через `VAS 6154 / VNCI`, 29-битный TX в D-PDU RawMode (`BCM` / `MRR` / `ELV`), `openpdu` и часть веток `MRR` / `ELV` / `Kombi SW 2220` нуждаются в обкатке на реальных блоках и адаптерах.
- **Прямое подключение к `17 FPK_E`** (без шлюза `19 J533`) физически требует нативный CAN (`CANable / SLCAN / candleLight`) из-за шага `0.35 мс/кадр` в потоке level 8. С `VAS 6154 / VNCI` работайте с `FPK_E` **через шлюз `19 J533`** (`BURST-GO`).

---

### 🇬🇧 What's New in `2.3.0-rc1`

#### `17 FPK_E / AID` — Digital Instrument Clusters (Continental RH850/D1M2A)
- **Keyless level-8 access & full CAN readout:** `SW 83A (6181)`, `SW 1701 (5NA920790D)`, `SW 1703`, and `SW 1711 (5E0920790A)` with `F187`/`F189` + stack refinement, reading all 5 regions (`DataFlash 64 KB`, `Extra Area 256 B` + `IDAUTH` check including unlocked `Extra Area`, `UFlash 32 KB`, `BFlash 96 KB`, `CodeFlash 2 MB`), fast `0x6F1` streaming with automatic `UDS 0x23` fallback, and retry handling across background `R_EEL_Handler` P/E windows.
- **Hardware RV40F FACI Blank-Check (`0x71`) on `DataFlash` reads:** full reads, GUI/CLI `dflash` reads, and post-write readback run hardware Blank-Check across all 64 KB (with `VB_head` concurrency protection against `R_EEL_Handler`) and clean floating-gate noise in erased cells to deterministic `0xFF`. Saved `Dflash.bin` files are now safe for both ContiTool CAN writes and external programmers (`VVDI Prog`, `Multiprog`, `UPA`, `Orange5`).
- **Smart CAN `DataFlash` writer + `SWRESA`:** zero-erase `smart_eel_append`, `smart_tail_update`, `full_blank_checked_diff`, foreign `FD11` / `Kombi VDD` dump guard, and power-fail-safe erase ordering.
- **Offline `EEL T01` editor & A→B Immo transfer:** edit `VIN`, odometer (voting + even parity), `0x0600` coding, `PowerClass`, partner mask, `KESSY`, `K_c`, `IKA/CP`, `K_ffb`, and transponders; donor **A→B** transfer including cross-family `17 Kombi VDD` donors.
- **Stock LF coil key learning wizard:** live `S0/S1` RAM extraction when a working key is held to the coil, **non-destructive additive learning (mode 5)** without wiping existing keys, and classic `2E 02F7` → `40 00` → `80 00` preserving `KESSY`.
- **Engineering `FBL RSA` & bench panel:** `BOLO` / `.FBL_RSAKEY` analysis, `DataFlash` RSA-1024 replacement, offline `BOLO` patching, ODX signing, plus bench controls (`KL15`, speed/RPM/temp simulation, MFL buttons, DTC).

#### `17 Kombi VDD` — VDO/VDD Instrument Clusters (V850E2/Dx4, `EV_DashBoardVDDMQBAB`)
- **Dedicated workbench & CLI (`contitool kombi ...`)**, cleanly separated from RH850 `FPK_E`.
- **Verified platforms:** `5NA 920 740 B (SW 0310, 132 EEL records)` and `8V0 920 860 E (SW 2220, 130 EEL records, hardware-verified 75-byte EEL 0x0068)`.
- **`FD11 SL 7` + built-in `SA1` lockout reset:** known/cached `SL 7` key or `10 4F + SA1` extraction with automatic `+0x62EF` (`27 04 00 00 62 EF`) delay-timer reset on `7F 27 37`. Runs over standard 11-bit UDS directly on the bench (`CANable`, `VAS 6154 / VNCI`, `J2534`) or behind any gateway.
- **EEL read/write, LF coil learning & A→B transfer:** CRC-32-verified temporary `immo_mode = 0` with guaranteed restore, native RAM `S0/S1` extraction, additive mode-5 key learning, and A→B transfer.

#### `09 BCM` — Continental MQBAB Central Electrics
- **Workbench & CLI (`contitool bcm ...`):** passport, status, DTCs, and `GFA`/`IKA`/`K_ffb` extraction for `SW 0173`, `0175`, `0212`, `0253` (`5Q0 937 084 BL / BQ / CJ / CG`, etc.).
- **Fail-safe key workflows:** pre-bridge UDS profile verification before entering the J533 bridge, mandatory fail-closed remote (`FFB` / `K_ffb`) backup & restore during `GFA` reads, and masked secrets in logs.
- **Remote (`FFB`) adaptation:** manual slot/frequency/counter management plus **direct FFB material transfer from `FPK_E` or `Kombi VDD` dumps (or live over CAN)**.

#### `13 ACC MRR` — Bosch MRRevo14F Radar (`3QF` / `5Q0`)
- **Workbench & CLI (`contitool mrr ...`):** passport, status, DTCs, XCP & fast SRAM-driver `DFlash` (FEE) and `CFlash` read/write with pre/post sector checksum verification.
- **Component Protection & `SWaP`:** `GFA`/`IKA` read/write, CP counter reset, **CP deactivation**, and **Gen1/Gen2 `SWaP` activation** with stock rollback.
- **`FRF` / `ODX` flashing:** built-in `FRF` decryptor, compatibility checks, and uninterruptible erase/program guards.

#### `2B ELV` — J764 Steering Lock (RH850/F1L)
- **Workbench & CLI (`contitool elv ...`):** passport, status, DTCs, 32 KB `DataFlash` readout (`0x1BFD8A0B/0A`), offline `EeeLib` triple-copy CRC parser/editor, `2E 02E2` or cluster-dump adaptation (`FPK_E` / `Kombi`), virginization, `IDAC` reset, and `31 01 02 03` + multi-frame ISO-TP WFS5 check with automatic `idac_state` recovery.

#### Bus Scanner, Transparent `19 J533` RAM-Bridge & `openpdu`
- **Multi-ECU workspace & CAN bus scanner:** redesigned `3×2` Start screen with full-bus scan, live **CAN Bus** topology screen, header ECU switcher, and auto-targeted CAN Terminal.
- **Transparent `J533CanBridge`:** `ch3 Diag CAN ↔ ch0 Komfort / ch1 Ext / ch2 Drive` bridge with `RSCAN0 GAFL` hardware filter, **VAS 6154 / VNCI** support (full RawMode), and gateway-side **`BURST-GO`** level-8 frame generator for `FPK_E`.
- **Direct `VAS 6154 / VNCI` for slave ECUs:** lifted unnecessary native-only restrictions on direct `VNCI / D-PDU` bench connections for `17 Kombi VDD`, `09 BCM`, `13 ACC MRR`, and `2B ELV` (including direct CAN wake bursts).
- **Experimental `openpdu` package:** standalone pure-Python TCP client for the VAS 6154 protocol (port `4500`, runs on macOS/Linux without vendor D-PDU drivers; not wired into the GUI yet).

#### Privacy, Transport & Hardening (640+ Automated Tests)
- **Settings dialog & auto-update channels (`stable` / `candidate`):** switch update channels inside the app with strict channel isolation (stable and legacy builds never catch candidate releases, and RC users seamlessly graduate to final stable releases once published).
- **Automatic OS language & disclaimer language switch:** on first launch ContiTool picks Russian on Russian OS locales and English on all other locales, and adds a live **`RU | EN`** toggle directly inside the startup disclaimer so users can switch languages before accepting (saved across restarts).
- **Privacy-safe Problem Reports:** keys (`IKA`, `GFA`, `K_ffb`, `K_c`, `K_5`, `S0`, `S1`, `IDCODE`), `VIN`, and `FAZIT` are automatically redacted and secret-bearing files excluded whenever "Attach dumps" is unchecked.
- **Transport & applet reliability:** eliminated 250 ms/frame batch stalls in `J2534Bus`, hardened UDS prefix validation and `nonraw` D-PDU ISO-TP sessions, and tightened RH850 applets (`PSW.ID | PSW.NP`, split FACI P/E transitions).
- **GUI safety:** async callback lifecycle guards on screen close/switch, destructive confirmations for `BCM FFB` and `FPK_E 2E 02F7`, and close-block protection while a CAN task is active.

#### Known Rough Edges in `2.3.0-rc1`
- Not every hardware/software revision of the new ECUs has been bench-verified yet; unverified `PN + SW` pairs display a warning banner.
- `BURST-GO` over `VAS 6154 / VNCI`, 29-bit D-PDU RawMode TX (`BCM` / `MRR` / `ELV`), `openpdu`, and several `MRR` / `ELV` / `Kombi SW 2220` paths need live community bench testing.
- **Direct `17 FPK_E` bench access** (without a `19 J533` gateway) physically requires a native CAN adapter (`CANable / SLCAN / candleLight`) because the level-8 stream needs `0.35 ms/frame` pacing. With a `VAS 6154 / VNCI`, connect `FPK_E` **through a `19 J533` gateway** (`BURST-GO`).

## 2.2.1a — 2026-11-27

### 🇷🇺 Добавлено
- **Окно «Настройки» и выбор канала автообновлений (`stable` / `candidate`):**
  - В шапку программы и меню **«Файл → Настройки…»** (`Ctrl+,` / `⌘,`) добавлен диалог настроек с выбором канала обновлений и кнопкой немедленной проверки.
  - **`stable` (по умолчанию):** получает только проверенные основные релизы из `main` (`/releases/latest`) — кандидат-релизы (`-rc`) и пререлизы жёстко отсеиваются и никогда не пересекаются со стабильной веткой. Старые версии ContiTool (до `2.2.1a`) также видят только стабильный канал и не поймают кандидат-релиз.
  - **`candidate`:** открывает получение ранних релиз-кандидатов новых веток (например, `2.3.0-rc1` с поддержкой `17 FPK_E / AID`, `17 Kombi VDD`, `09 BCM`, `13 ACC MRR`, `2B ELV` и RAM-моста `J533`), а после выхода финальной версии автоматически переводит на неё.
- **Улучшенный подбор архива при обновлении:** проверка архитектуры CPU (`arm64` / `x86_64`) и строгая фильтрация только `https://`-ссылок релизов.

### 🇬🇧 Added
- **Settings dialog & auto-update channel switcher (`stable` / `candidate`):**
  - Added a **Settings** button in the header and **File → Settings…** (`Ctrl+,` / `⌘,`) to choose the update channel and trigger an immediate update check.
  - **`stable` (default):** tracks verified `main` releases only (`/releases/latest`) — release candidates (`-rc`) and pre-releases are strictly filtered out and never leak into the stable channel. Older ContiTool builds (prior to `2.2.1a`) also stay isolated on stable releases only.
  - **`candidate`:** opts into early release candidates ahead of `main` (such as `2.3.0-rc1` with `17 FPK_E / AID`, `17 Kombi VDD`, `09 BCM`, `13 ACC MRR`, `2B ELV`, and the `J533` RAM-Bridge) and seamlessly upgrades to the final release once it ships.
- **Hardened update asset matching:** CPU architecture matching (`arm64` / `x86_64`) and strict `https://` URL validation for release downloads.

## 2.2.1 — 2026-11-23

### 🇷🇺 Исправлено
- **D-PDU на локализованных Windows (`'NoneType' object has no attribute 'splitlines'`, #47):** в `vci_programs_running()` добавлен `errors="replace"` для декодирования вывода `tasklist` (который на турецкой и других не-UTF-8 локалях Windows выводит байты OEM-кодировки, обрушавшие поток чтения `subprocess` с `stdout=None`) и защита от пустого вывода.
- **Чтение памяти через J2534 (`PassThruReadMsgs: J2534 error 0x12 / ERR_BUFFER_OVERFLOW`, #45):** для адаптеров J2534 (в том числе Scanmatik SM2 USB) размер пакета чтения по умолчанию снижен до 16 КБ (`4 × 4 КБ`), увеличен пакетный буфер приёма `_RX_BATCH` до 256 кадров, добавлена очистка буфера `PassThruIoctl(CLEAR_RX_BUFFER = 0x08)`, обработка `ERR_BUFFER_OVERFLOW` в `drain_rx` / `drain_until_quiet` и защита очистки при повторах в `read_memory_area()` с автоматическим уменьшением пакета до 4 КБ.
- **Заводской RAM-Loader на медленных VNCI 6154A (`0300020001` / `0300050006`, #49, #51):**
  - В `DPduBus` добавлено адаптивное окно отправки RawMode: при стабильной задержке TX-примитива ≥ 50–80 мс (на отдельных VNCI задержка достигает 130–200 мс и превышает ~150 мс межкадровый таймаут RAM-Loader) окно автоматически расширяется с 1 до 4 кадров с немедленным возвратом к 1 при `ERR_TX_QUEUE_FULL`.
  - В `send_loader_payload()` добавлена повторная синхронизация `84 00 00 00 00` после ответа `0300020001` / `0300050006` (закрывающего предыдущий оборванный пакет), добавлена расшифровка этих кодов ошибки в `_probe_beacon_in_loader()`, а `_loader_reset_command()` теперь повторяет сброс `FE FF` до 3 раз при потере кадра синхронизации.
- **Устойчивость прошивки приложения по UDS `0x36 TransferData` (`PDU_ERR_EVT_PROT_ERR 0x105` / `No CAN frame from 0x77A`, #44):** при разовом сбое протокола на аппаратном ISO-TP (`0x105` при живом канале VCI) идемпотентный блок `0x36` теперь повторяется до 2 раз на том же аппаратном канале `ISO_15765` вместо немедленного и необратимого сброса на программный RawMode для всех оставшихся блоков; на программном ISO-TP также добавлен однократный повтор блока `0x36` при разовом таймауте.
- **Диагностика отказа входа в сессию программирования (`10 02 -> 7F 10 22`, #52):** анализируются и выводятся коды невыполненных предусловий из ответа `31 01 02 03`, при `7F 10 22` (`conditionsNotCorrect`) сразу выдаётся понятное сообщение с проверкой питания на столе (`+12 В` на контактах `1 KL30` и `14 KL15`, `12.5–13.5 В`) без лишнего опроса `0x6F0` и холостых сбросов.

### 🇬🇧 Fixed
- **D-PDU on localized Windows (`'NoneType' object has no attribute 'splitlines'`, #47):** `vci_programs_running()` now passes `errors="replace"` when decoding `tasklist` output (whose OEM-codepage bytes on Turkish and other non-UTF-8 Windows locales killed Python's `subprocess` reader thread and left `.stdout` as `None`) and safely guards empty output.
- **Memory reads over J2534 (`PassThruReadMsgs: J2534 error 0x12 / ERR_BUFFER_OVERFLOW`, #45):** J2534 adapters (including Scanmatik SM2 USB) now start with 16 KB bursts (`4 × 4 KB`), use a larger `_RX_BATCH = 256`, flush the RX queue via `PassThruIoctl(CLEAR_RX_BUFFER = 0x08)`, handle `ERR_BUFFER_OVERFLOW` inside `drain_rx` / `drain_until_quiet`, and guard retry cleanup in `read_memory_area()` while stepping bursts down to 4 KB on overflow.
- **Factory RAM-Loader on high-latency VNCI 6154A units (`0300020001` / `0300050006`, #49, #51):**
  - `DPduBus` now uses an adaptive RawMode TX pipeline window: when waited TX primitive latency reaches ≥ 50–80 ms (some VNCI units take 130–200 ms per frame, exceeding the RAM-Loader's ~150 ms inter-frame timeout), the window expands from 1 to 4 in-flight frames and immediately drops back to 1 if `ERR_TX_QUEUE_FULL` is ever seen.
  - `send_loader_payload()` now retries `84 00 00 00 00` sync once after `0300020001` / `0300050006` (which aborts a prior broken packet), `_probe_beacon_in_loader()` explains those loader abort codes, and `_loader_reset_command()` retries `FE FF` reset sync up to 3 times on dropped frames.
- **UDS `0x36 TransferData` flash resilience (`PDU_ERR_EVT_PROT_ERR 0x105` / `No CAN frame from 0x77A`, #44):** transient hardware ISO-TP glitches (such as D-PDU `0x105` while the VCI link remains online) now retry the idempotent `0x36` block up to 2 times on the live hardware `ISO_15765` link instead of permanently falling back to slow RawMode software ISO-TP for the remaining blocks; software ISO-TP also retries a `0x36` block once on transient timeout.
- **Programming Session refusal diagnostics (`10 02 -> 7F 10 22`, #52):** ContiTool now inspects and logs non-zero precondition failure bytes from `31 01 02 03` and raises a clear bilingual `ProgrammingConditionsError` on `7F 10 22` (`conditionsNotCorrect`) with bench power guidance (`+12 V` on both Pin `1 KL30` and Pin `14 KL15`, `12.5–13.5 V`), skipping redundant `0x6F0` probes and blind reset loops.

## 2.2.0 — 2026-11-20

### 🇷🇺 Исправлено
- **VAS 6154 / VNCI (D-PDU): чтение и запись памяти на адаптерах, у которых RawMode «молчит» без предварительного запуска CAN1 (#29, #30, PR #39 — спасибо `@pokucis`):** у части адаптеров VAS6154A канал CAN1 в RawMode не выходит на шину (возвращая только собственное TX-эхо), пока на нём хотя бы раз не запущен протокольный канал, а после запуска принимает только идентификатор ответа этого канала. ContiTool раньше считал, что такой адаптер не даёт канал заводского RAM-Loader. Теперь, если RawMode не получил ответа, ContiTool запускает CAN1 коротким аппаратным каналом `ISO_15765` (~35 мс; VCI при старте шлёт функциональный `0x700 02 3E 80`) и остаётся на raw CAN. Переключение фильтра приёма повторяется на паре `0x6F0/0x6F1` перед обменом с RAM-Loader и на `0x710/0x77A` перед UDS, поэтому ответы RAM-Loader на `0x6F1` штатно доходят при чтении и записи памяти. Адаптеры, у которых RawMode работает сразу, это не затрагивает.
- **Диагностика D-PDU и потокобезопасность трассировки эха:** в `can.jsonl` добавлены строки `tx_echo` (эхо VCI для коротких кадров синхронизации и кадров, отправленных самим VCI), обеспечена потокобезопасная очистка `echo_trace` при закрытии сессии, сброс флагов запуска CAN1 при переборе модулей D-PDU и сохранение накопленных ошибок приёма (`FrameError`) при переключении фильтра CAN1.

### 🇬🇧 Fixed
- **VAS 6154 / VNCI (D-PDU): memory reads and writes on adapters whose RawMode stays silent until CAN1 is started (#29, #30, PR #39 — thanks to `@pokucis`):** some VAS6154A units keep CAN1 off the bus in RawMode (returning only local TX echoes) until a protocol link has been started on it once, and afterwards filter reception to that link's response ID. ContiTool previously treated such adapters as lacking the factory RAM-Loader channel. Now, when RawMode gets no answer, ContiTool starts CAN1 with a short hardware `ISO_15765` link (~35 ms; the VCI sends a functional `0x700 02 3E 80` on start) and stays on raw CAN. Reception filtering is switched to `0x6F0/0x6F1` before RAM-Loader traffic and back to `0x710/0x77A` before UDS, so RAM-Loader replies on `0x6F1` arrive cleanly for both memory reads and writes. Adapters whose RawMode works straight away are unaffected.
- **D-PDU diagnostics & receive-path hardening:** `can.jsonl` now records `tx_echo` entries (the VCI's echo of short frames such as loader sync and of frames sent autonomously by the VCI), with thread-safe `echo_trace` teardown on link close, per-module priming-flag reset across D-PDU candidates, and preservation of pending `FrameError` events across CAN1 filter switches.

## 2.1.5 — 2026-11-20

### 🇷🇺 Исправлено
- **Запись блоков `CodeFlash` через `FACI` в RAM-Loader (`No CAN frame from 0x6F1 within 60.0s`, #38, #40, #42):** исправлено невыровненное смещение заголовка `PAYLOAD_DATA` в стабе `CFLASH_FACI_STUB` (722 Б → `0xFEDF840A`, `mod 4 == 2`), которое приводило к аппаратному исключению RH850/F1L `MAE` (`0x00C0`) на первой инструкции `ld.w` и немедленному перезапуску процессора при записи загрузочных блоков `#4`/`#5` (Engineering Mode OTP `0xA167`, восстановление записи FBL после UDS), прямой записи `--raw-faci` и записи `Uflash` с явным `IDCODE`. Стаб `CFLASH_FACI_STUB` выровнен до 724 Б (`0xFEDF840C`, `% 4 == 0`), в самопроверки `verify_payload_self_tests()` и RH850-эмулятор добавлена строгая проверка 4-байтового выравнивания.
- **Автоматический переход на прямую запись `CodeFlash` через `FACI` при отказе `EraseMemory` (`7101ff0001`, #41):**
  - В `can_write_cflash()` добавлена предварительная проверка совпадения `IDCODE` из `Extra Area` (`0xFF300050`) с `SELFID` в `CodeFlash+0xAB00`: при расхождении (например, чистый `0xFF*16` в `Extra Area`) встроенный в FBL драйвер `R_FCL` не проходит проверку `IDST` и отклоняет `31 01 FF 00` с кодом `7101ff0001`, поэтому ContiTool сразу записывает изменённые блоки напрямую через `FACI` в активном RAM-Loader.
  - Если загрузчик FBL всё же вернул ошибку на `EraseMemory (31 01 FF 00)` (`FblEraseFailedError`), выполняется автоматический fallback на прямую запись через `FACI` с проверкой целостности блоков `#4` и `#6` (и восстановлением любых частично стёртых блоков) и полной побайтовой сверкой всех 1.5 МБ `CodeFlash`.

### 🇬🇧 Fixed
- **FACI `CodeFlash` block programming in RAM-Loader (`No CAN frame from 0x6F1 within 60.0s`, #38, #40, #42):** fixed 2-byte misaligned `PAYLOAD_DATA` in `CFLASH_FACI_STUB` (722 B → `0xFEDF840A`, `mod 4 == 2`), which triggered an RH850/F1L hardware Misaligned Access Exception (`MAE`, vector `0x00C0`) on the first `ld.w` header read and immediately reset the MCU during boot block `#4`/`#5` writes (Engineering Mode OTP `0xA167`, post-UDS FBL record restore), `--raw-faci` writes, and custom-`IDCODE` `Uflash` writes. `CFLASH_FACI_STUB` is now 4-byte aligned to 724 B (`0xFEDF840C`), and both `verify_payload_self_tests()` and the RH850 test emulator strictly enforce word alignment.
- **Automatic direct `FACI` fallback when FBL `EraseMemory` fails (`7101ff0001`, #41):**
  - `can_write_cflash()` now checks whether the MCU's `Extra Area` `IDCODE` (`0xFF300050`) differs from `CodeFlash+0xAB00` `SELFID` (e.g. blank `0xFF*16`): because the stock FBL's `R_FCL` only authenticates with `CodeFlash+0xAB00` and rejects `31 01 FF 00` with `7101ff0001`, ContiTool now proactively switches to direct `FACI` programming of the modified blocks in the active RAM-Loader.
  - If FBL still rejects `EraseMemory (31 01 FF 00)` (`FblEraseFailedError`), `can_write_cflash()` automatically recovers via direct `FACI` programming in RAM-Loader, checking blocks `#4` and `#6` (and restoring any partially erased blocks) followed by full 1.5 MB byte-for-byte readback verification.

## 2.1.4 — 2026-11-20

### 🇷🇺 Исправлено
- **Корректная обработка старых SWaP-сертификатов с чужим `VCRN` на б/у шлюзах после онлайн-перепривязки CP:**
  - Анализатор `analyze_dflash_swap()` теперь сверяет 5-байтовый `VCRN` внутри каждого слота `FSC` (`0xDD00..0xE780`) с актуальным `VCRN` шлюза в `NvM 0x7C` (`0xDC0C`): отклонённые донорские сертификаты с чужим `VCRN` выносятся в отдельный список `foreign_fscs`, больше не подставляют чужой `VIN` автомобиля-донора в паспорт блока / диалоги SWaP и не считаются активными функциями.
  - В `apply_dflash_swap_fecs()` добавлена проверка совпадения `VCRN` перед сохранением существующего слота: сертификаты с чужим `VCRN` теперь гарантированно пересобираются в `Multi-FSC` под текущий `VCRN` шлюза (как при настройке SWaP в GUI/CLI, так и при автоактивации `can_activate_swap` во время загрузки параметрии ZDC), а невыбранные донорские слоты очищаются при замене списка функций.
  - В GUI (раздел «SWaP / FEC» и диалог настройки SWaP) и в CLI (`inspect --dflash`) донорские слоты с чужим `VCRN` отображаются отдельно с понятным предупреждением.
- **Уточнение идентификатора `VCRN`:** в отчёте CLI и документации исправлен UDS DID для 5-байтового `VCRN` шлюза с `0x3C03` на **`0x3C0A`**.

### 🇬🇧 Fixed
- **Proper handling of leftover foreign-`VCRN` SWaP certificates on used gateways after online CP adaptation:**
  - `analyze_dflash_swap()` now compares each `FSC` slot's 5-byte `VCRN` (`0xDD00..0xE780`) against the gateway's current `VCRN` in `NvM 0x7C` (`0xDC0C`): rejected donor certificates with a mismatched `VCRN` are separated into `foreign_fscs`, no longer leak the donor vehicle's `VIN` into the ECU passport or SWaP dialogs, and are not reported as active features.
  - `apply_dflash_swap_fecs()` now requires a matching `VCRN` before preserving an existing slot byte-for-byte: foreign-`VCRN` donor slots are always rebuilt as `Multi-FSC` records bound to the gateway's current `VCRN` (both in GUI/CLI SWaP configuration and in `can_activate_swap` during ZDC dataset upload), and unselected donor slots are erased when replacing the feature set.
  - The GUI SWaP screen, SWaP activation dialog, and CLI `inspect --dflash` report now display foreign-`VCRN` donor slots separately with an explicit warning.
- **Corrected `VCRN` UDS DID label:** updated the gateway 5-byte `VCRN` DID reference from `0x3C03` to **`0x3C0A`** in CLI output and documentation.

## 2.1.3 — 2026-11-18

### 🇷🇺 Исправлено
- **Поддержка загрузчиков `HW 517` и `HW 518` (`3Q0907530B` / `3Q0907530C`, #36, #37):** анализатор `Uflash.bin`, патчер инженерного загрузчика и живой CAN-пробник `RSA_PROBE_PAYLOAD` теперь автоматически определяют фактический адрес процедуры проверки RSA-1024 в сборке FBL — как стандартный `+0x342A` (`0x010033FC`, `HW 521+`), так и смещённый `+0x3444` (`0x01003416`, `HW 517` / `HW 518`). Устранены ошибки распознавания загрузчика и сбои при полном восстановлении бэкапа (`CodeFlash + DataFlash + Uflash`).
- **Аутентификация `SELFID` (`IDCODE`) из `Extra Area` и автоматический переход на прямую запись `CodeFlash` при OTP-защите `Uflash` (#31, #34):**
  - Перед записью через `FACI` считывается окно `Extra Area` (`0xFF300000..0xFF3000FF`): проверяются аппаратные регистры защиты `OTPEUA` (`0xFF300048`), `OTPCFL0`/`OTPCFL1` и флаги безопасности (`0xFF300060`), а для регистра `SELFID` (`0xFFA08000`) используется актуальный 128-битный `IDCODE` из `0xFF300050` с контролем статуса `IDST` (`0xFFA08010`) и автоматическим перебором `0xFFFFFFFF * 4` на чистых процессорах.
  - Если область `Extended User Area` (`Uflash`) закрыта заводским OTP-замком (`OTPEUA` бит 0 == `0` или `FACI` возвращает `marker=3, FSTATR=0x0000C000` на `0x01000000`), операции **«Запись в блок»**, адаптация ключей под ключ (`turnkey`) и восстановление бэкапа автоматически переключаются на прямую поблочную запись `CodeFlash` через `FACI` в `RAM-Loader` (`raw_faci=True`) без модификации заводского `Uflash`, а при одиночной записи `Uflash` шлюз штатно выводится обратно в режим приложения.

### 🇬🇧 Fixed
- **`HW 517` and `HW 518` bootloader support (`3Q0907530B` / `3Q0907530C`, #36, #37):** `Uflash.bin` analysis, engineering bootloader patching, and the live CAN `RSA_PROBE_PAYLOAD` now dynamically locate the FBL RSA-1024 verification routine across both `+0x342A` (`0x010033FC`, `HW 521+`) and `+0x3444` (`0x01003416`, `HW 517` / `HW 518`), resolving unrecognised bootloader errors and full backup restore failures (`CodeFlash + DataFlash + Uflash`).
- **`Extra Area` `SELFID` (`IDCODE`) authentication and automatic direct `CodeFlash` `FACI` fallback on OTP-locked `Uflash` (#31, #34):**
  - Before `FACI` programming, ContiTool now inspects `Extra Area` (`0xFF300000..0xFF3000FF`) for `OTPEUA` (`0xFF300048`), `OTPCFL0`/`OTPCFL1`, and security flags (`0xFF300060`), authenticates `SELFID` (`0xFFA08000`) using the authoritative 128-bit `IDCODE` at `0xFF300050`, verifies `IDST` (`0xFFA08010`), and automatically retries `0xFFFFFFFF * 4` when `Extra Area` `IDCODE` is blank.
  - When `Extended User Area` (`Uflash`) is permanently factory OTP-locked (`OTPEUA` bit 0 == `0` or `FACI` returns `marker=3, FSTATR=0x0000C000` at `0x01000000`), **“Write to ECU”**, turnkey key adaptation, and backup restore automatically fall back to direct in-RAM `FACI` `CodeFlash` block programming (`raw_faci=True`) while leaving stock `Uflash` untouched, and standalone `Uflash` writes cleanly return the gateway to Application mode.

## 2.1.2 — 2026-11-15

### 🇷🇺 Исправлено
- **Запись `Uflash` и `CodeFlash` через `FACI` на новых шлюзах `3Q0907530G` HW `527` (`A3C09035702`, #31):** устранена ошибка `FACI status error: marker=2, FSTATR=0x0000C000` на блоках свежей ревизии Vitesco (`3Q0907530AR` / `AS`, `SW 5502+`), где вывод `FLMD0` остаётся в `Low` при `FLMDCNT = 0`. Перед входом в режим `Code Flash P/E` стабы `FACI` теперь программно выставляют `FLMDCNT = 1` через защищённую последовательность `FLMDPCMD = 0xA5` с ожиданием `FPMON.FWE == 1` (`0xFFA10000` бит 7) и фиксации `FENTRYR == 0x0001`, сбрасывают застарелый `ILGLERR`, обслуживают сторожевые таймеры `WDTA0` / `WDTA1` при стирании и программировании страниц, а при выходе гарантированно возвращают `FENTRYR = 0x0000`, очищают кэш инструкций (`CFCNT` + `synci`) и снимают `FLMDCNT = 0` даже в случае ошибки.
- **Диагностика ошибок `FACI` при записи флеш-памяти:** в `uflash_write_result.json` / `cflash_write_result.json` и текст ошибки добавлен снимок регистров контроллера (`FPMON`, `FLMDPS`, `FASTAT`, `FENTRYR`, `FPCKAR`).

### 🇬🇧 Fixed
- **`Uflash` and `CodeFlash` `FACI` programming on newer `3Q0907530G` HW `527` gateways (`A3C09035702`, #31):** fixed `FACI status error: marker=2, FSTATR=0x0000C000` on late Vitesco hardware revisions (`3Q0907530AR` / `AS`, `SW 5502+`) where `FLMD0` remains `Low` while `FLMDCNT = 0`. Before entering `Code Flash P/E`, both `FACI` stubs now assert `FLMDCNT = 1` via the `FLMDPCMD = 0xA5` protected write sequence, poll `FPMON.FWE == 1` (`0xFFA10000` bit 7) and `FENTRYR == 0x0001`, clear any stale `ILGLERR` latch, service `WDTA0` / `WDTA1` during block erase and page programming, and unconditionally restore `FENTRYR = 0x0000`, flush the code flash cache (`CFCNT` + `synci`), and clear `FLMDCNT = 0` on both completion and error paths.
- **`FACI` flash-write error diagnostics:** `uflash_write_result.json` / `cflash_write_result.json` and raised error messages now capture a snapshot of the `FACI` state registers (`FPMON`, `FLMDPS`, `FASTAT`, `FENTRYR`, `FPCKAR`).

## 2.1.1 — 2026-11-14

### 🇷🇺 Добавлено
- **Отображение и чтение аппаратных идентификаторов процессора RH850/F1L (`IDCODE` и `CHIP ID`):**
  - **128-битный `IDCODE` (`SELFID`, 16 Б):** автоматически извлекается из `CodeFlash` (`0x0000AB00..0x0000AB0F`), а также из `Extra Area` (`0xFF300050..0xFF30005F`, смещение `+0x50`) при чтении `OPBT` по CAN или открытии 256-байтного дампа `ExtraArea.bin` с автоматической сверкой совпадения обоих значений.
  - **Кремниевый `CHIP ID` (`0xFFCD00E0..0xFFCD00FF`, 32 Б в блоке `SCDS0`):** автоматически вычитывается в режиме `RAM-Loader` при чтении `OPBT` (`can read-opbt`) и полном чтении блока (`can backup`), сохраняется в `manifest.json` / `read_opbt.json` и отображается с расшифровкой ASCII-кода партии пластины (`Wafer / Lot`).
  - Оба идентификатора выводятся отдельной строкой в верхней панели паспорта блока, в сводной таблице раздела **«EEPROM и OPBT»**, в подробном отчёте GUI и в выводе команд CLI (`inspect` и `can read-opbt`).

### 🇬🇧 Added
- **RH850/F1L silicon hardware identifier readout and display (`IDCODE` & `CHIP ID`):**
  - **128-bit `IDCODE` (`SELFID`, 16 B):** automatically extracted from `CodeFlash` (`0x0000AB00..0x0000AB0F`) as well as `Extra Area` (`0xFF300050..0xFF30005F`, offset `+0x50`) during CAN `OPBT` reads or from 256-byte `ExtraArea.bin` dumps, with automatic cross-verification between `CodeFlash` and `Extra Area`.
  - **Silicon `CHIP ID` (`0xFFCD00E0..0xFFCD00FF`, 32 B in `SCDS0`):** automatically read inside `RAM-Loader` during `OPBT` reads (`can read-opbt`) and full ECU backups (`can backup`), recorded in `manifest.json` / `read_opbt.json`, and formatted alongside its decoded ASCII wafer/lot tag.
  - Both identifiers are shown in a dedicated row of the top ECU identity bar, in the **“EEPROM & OPBT”** register summary table, in the full GUI report, and in CLI output (`inspect` and `can read-opbt`).

## 2.1.0 — 2026-11-13

### 🇷🇺 Добавлено
- **Чтение и расшифровка внешней SPI EEPROM (`ST M95640`, 8 КБ) и опционных байтов `OPBT` (`OPBT0..OPBT8`, 36 Б):** выполняются в режиме «только чтение» через аппаратные апплеты RH850/F1L (`CSIH1` и окно `Extra Area`) без привязки к версии прошивки шлюза.
  - Полное чтение блока по CAN автоматически сохраняет `Eeprom.bin` и `Opbt.bin` вместе с основными дампами (`--no-extras` в CLI отключает это). Если `EEPROM` или `OPBT` прочитать не удалось, основной бэкап (`CodeFlash`, `Uflash`, `DataFlash`) не прерывается — ContiTool сохраняет его и выводит предупреждение (Warning).
  - На экране блока добавлен раздел **«EEPROM и OPBT»** с расшифровкой паспорта `NvM 0x00`, VIN, кодировки `0x0600`, списка оборудования `0x04A3`, АКБ `BEM`, блока безопасности `NvM 0x5E` (маска обученных слотов CP, `Master CP`, `Showroom`, инженерные флаги `0x80/0x81/0x83`), проверкой `CRC-16/CCITT-FALSE` по всем записям и битовой расшифровкой `OPBT0` / `OPBT8 (ICU-S)`.
  - В CLI добавлены команды `can read-eeprom`, `can read-opbt` и флаги `inspect --eeprom` / `--opbt`.
- **Редактор профилей движения (`FPA`):** добавлена поддержка целевых режимов `On` / `Off` (`0x0300`) и непрерывного 15-ступенчатого слайдера жёсткости подвески `DCC` (`Step 1..15`, атрибут `0xFFFE` в профиле `Individual`).
- **Индекс ПО (`F187`) в шапке блока и отчётах:** из таблицы аппаратных вариантов `FD_0DATA` и байта варианта `0x0000A600` (именно так сам шлюз формирует ответ на `UDS 22 F187`) определяется полный программный номер детали с буквенным индексом (`3Q0907530AA`, `AC`, `AG`, `AL`, `AR`, `AS`, `8S0907468N` и др.) и выводится в заголовке блока, отдельных графах паспорта (`Номер ПО`, `Версия ПО`, `Железо`, `Ревизия HW`) и подробном отчёте.
- **Переработанный инженерный интерфейс:** нейтральная карбоново-цинковая палитра с явным сглаживанием шрифтов и поддержкой HiDPI (`PassThrough`), цельные одноуровневые карточки и таблицы без визуального шума и рамок-бейджей, лаконичная двустрочная шапка блока с атомарными полями паспорта, сводка загруженных дампов памяти в боковой панели и скрываемый по `Ctrl+J` журнал операций.

### 🇷🇺 Исправлено
- **Редактор профилей движения (`FPA`, #24):** исправлен каталог функциональных групп `CharismaFunctions` (`0x01..0x1C` — `Motor`, `Getriebe`, `Lenkung`, `DCC`, `ACC`, `Kurvenlicht`, `Klima`, `Bussound` и др.), порядок целевых режимов (`8: On`, `9: Off`, `10: Snow`), Big-Endian формула байта `PaCo` (`12 - (pbit - 1) // 8`) и список силовых групп `KL15` (`0x04 EDS` больше не помечается как требующая перезапуска двигателя).
- **Загрузка параметрии ZDC по CAN (#26):** по UDS теперь выгружаются только реально изменённые блоки датасета вместо перезаписи всех непустых блоков; адреса `RequestDownload (0x34)` определяются динамически из таблицы прошивки `CodeFlash` (если дамп открыт), а при отказе `7F 34 31` / `7F 34 70` выводится понятное объяснение с предложением записать `DataFlash` через RAM-Loader.
- **VAS 6154 / VNCI (D-PDU, #10, #23, #28):**
  - Добавлен автоматический переход на резервный канал ODIS с фиксированными ID (`ISO_11898_RAW`, `CP_CanRespUUDTFormat = 5`) или аппаратный `ISO_15765` (ISO-TP), если адаптер открывает `RawMode` (`rc = 0`), но его `monitor` (`0x80000001`) не видит ответы `0x77A`; прошивка `FRF` / `ODX` теперь целиком идёт через аппаратный сеанс `ISO_15765`, как в ODIS.
  - Исправлена остановка чтения `CodeFlash` (1,5 МБ) через RAM-Loader в районе ~1,1 МБ на драйвере D-PDU 27.2 (#28) без переоткрытия каналов: убрана покадровая запись `can.jsonl` на 200 000 кадров потока `0x6F1` (вызывавшая отставание очереди `PDUGetEventItem`), размер одного пакета чтения по D-PDU снижен с 64 КБ до 16 КБ (2048 кадров), ужесточена проверка завершающего 2-байтового маркера `00 00` (чтобы данные `00 00 …` не принимались за конец потока), а при ошибке чтения шлюз автоматически возвращается из `RAM-Loader` в штатный режим.
  - После автоматического обновления прошивки адаптера драйвером D-PDU добавлено повторное переподключение при перезагрузке USB-интерфейса VCI; ID ресурса `RawCAN` определяется из `MDF`-файла драйвера с резервным перебором `0x10000`.
- **CANable / SLCAN на Windows (чтение памяти через RAM-Loader):** устранена потеря кадров потока `0x6F1` (`Stream stopped after ~30000/65536 bytes`) на штатных USB-CDC адаптерах CANable (`0x16D0:0x117E`). Побайтовое чтение `serialPortOrig.read(1)` в `python-can` (~70 000 вызовов Win32 `ReadFile` в секунду) заменено пакетным чтением `in_waiting` с увеличением приёмного буфера драйвера `usbser.sys` (`SetupComm`) до 256 КБ.
- **Неподдерживаемые шлюзы `5Q0` и `Lear` (#8, #13, #14, #15):** проверка аппаратной платформы добавлена непосредственно перед входом в RAM-Loader во всех CAN-операциях, чтобы исключить неинформативную ошибку `7F 22 31` на блоках MPC5607B / MPC5748G.

### 🇬🇧 Added
- **Read-only backup and decoding of external SPI EEPROM (`ST M95640`, 8 KB) and RH850 Option Bytes (`OPBT0..OPBT8`, 36 B):** read over Diagnosis CAN via firmware-independent RH850/F1L hardware applets (`CSIH1` SPI and `Extra Area` window) that restore all peripheral registers before returning.
  - Full CAN backups automatically include `Eeprom.bin` and `Opbt.bin` alongside the main flash areas (`--no-extras` in CLI skips them). If `EEPROM` or `OPBT` cannot be read, the main backup (`CodeFlash`, `Uflash`, `DataFlash`) does not abort — ContiTool saves it cleanly and shows a Warning.
  - Added the **“EEPROM & OPBT”** service page in the GUI with full decoding of `NvM 0x00` passport, VIN, coding `0x0600`, installation list `0x04A3`, `BEM` battery data, `NvM 0x5E` security state (learned CP slot mask, `Master CP`, `Showroom`, `0x80/0x81/0x83` engineering flags), per-record `CRC-16/CCITT-FALSE` verification, and `OPBT0` / `OPBT8 (ICU-S)` bitfields.
  - Added CLI subcommands `can read-eeprom`, `can read-opbt`, and `inspect --eeprom` / `--opbt`.
- **Driving-profile editor (`FPA`):** added support for `On` / `Off` (`0x0300`) target modes and the 15-step continuous `DCC` damping slider (`Step 1..15`, `0xFFFE` in `Individual`).
- **Software part number & letter index (`F187`) in the ECU header and reports:** resolves the exact software part number (`3Q0907530AA`, `AC`, `AG`, `AL`, `AR`, `AS`, `8S0907468N`, etc.) directly from the `FD_0DATA` 8-tier variant table and `0x0000A600` hardware tier index (matching the gateway's own `UDS 22 F187` DID handler) and displays it in the ECU header, dedicated passport columns (`SW part`, `Software`, `HW part`, `Hardware`), and full report.
- **Redesigned engineering workbench GUI:** neutral carbon-zinc surface hierarchy with explicit antialiased UI & monospace typography and `PassThrough` HiDPI scaling, clean single-surface cards and register tables free of badge/pill clutter, a compact two-row ECU identity header with atomic passport columns, a sidebar memory-dump ledger, and a collapsible operation log drawer (`Ctrl+J`).

### 🇬🇧 Fixed
- **Driving-profile editor (`FPA`, #24):** fixed the `CharismaFunctions` group catalog (`0x01..0x1C` — `Engine`, `Gearbox`, `Steering`, `DCC`, `ACC`, `AFS`, `Climatronic`, `Interior sound`, etc.), target mode mapping (`8: On`, `9: Off`, `10: Snow`), Big-Endian `PaCo` byte indexing (`12 - (pbit - 1) // 8`), and `KL15` powertrain group tagging (`0x04 EDS` is no longer flagged as requiring an ignition cycle).
- **ZDC dataset upload over CAN (#26):** UDS upload now sends only the ZDC blocks actually modified since the base `DataFlash` read; `RequestDownload (0x34)` addresses are resolved dynamically from the open `CodeFlash` image when available, and `7F 34 31` / `7F 34 70` rejections report a clear explanation suggesting RAM-Loader `DataFlash` write.
- **VAS 6154 / VNCI (D-PDU, #10, #23, #28):**
  - Added automatic fallback to ODIS fixed-ID links (`ISO_11898_RAW`, `CP_CanRespUUDTFormat = 5`) or hardware `ISO_15765` (ISO-TP) when an adapter opens `RawMode` (`rc = 0`) with a deaf `0x80000001` monitor that delivers zero `0x77A` frames; `FRF` / `ODX` flashing now runs end-to-end on ODIS's `ISO_15765` session.
  - Fixed 1.5 MB `CodeFlash` RAM-Loader reads stalling past ~1.1 MB on D-PDU 27.2 (#28) without mid-transfer link reopening: eliminated per-frame `can.jsonl` serialization across ~200,000 `0x6F1` stream frames (which starved `PDUGetEventItem`), reduced D-PDU fed-reader bursts from 64 KB to 16 KB (2,048 frames), enforced exact 2-byte `00 00` end-frame matching so `00 00 …` flash data is never mistaken for stream completion, and added automatic return from `RAM-Loader` to Application when a read fails.
  - Added reconnect retries while the VCI reboots over USB right after a D-PDU firmware update, and dynamic `RawCAN` resource ID lookup from the driver's `MDF` file with fallback to `0x10000`.
- **CANable / SLCAN on Windows (RAM-Loader memory reads):** fixed `0x6F1` stream frame loss (`Stream stopped after ~30000/65536 bytes`) on genuine USB-CDC CANable adapters (`0x16D0:0x117E`). Replaced `python-can`'s byte-by-byte `serialPortOrig.read(1)` loop (~70,000 Win32 `ReadFile` IRPs/s) with bulk `in_waiting` reads and enlarged the `usbser.sys` `SetupComm` RX buffer to 256 KB.
- **Unsupported `5Q0` and `Lear` gateways (#8, #13, #14, #15):** added an upfront platform check inside `enter_ram_loader` across all CAN workflows so MPC5607B / MPC5748G units report a clear unsupported-hardware error instead of failing with `7F 22 31`.

## 2.0.4 — 2026-11-11

### 🇷🇺 Добавлено
- **Драйвер D-PDU 27.2 в комплекте (Windows):** лежит в `dpdu/VW_PDUAPI_27.2` рядом с программой и выбирается по умолчанию для VAS 6154 / VNCI. При подключении драйвер сам записывает в адаптер прошивку своей версии (около 30 секунд) — не отключайте адаптер до конца. Это безопасно: ODIS при следующем подключении так же запишет в адаптер свою версию. USB-драйвер адаптера (дополнение для VAS 6154) должен быть установлен в системе.
- **VAS 6154 / VNCI:** пока запущены ODIS или VCTool, ContiTool к адаптеру не подключается и пишет, что закрыть.

### 🇷🇺 Изменено
- **Драйверы D-PDU 30 и новее:** работа на них сейчас нестабильна — адаптер зависает посреди прошивки по UDS, примерно на 550-м блоке из 2975. Без вопросов работает только 27.2; для остальных версий в окне «Подключение» нужна отдельная галочка.
- **VAS 6154 / VNCI:** убрано переподключение к VCI во время длинной передачи, добавленное в 2.0.3b: зависание оно не предотвращало.

### 🇷🇺 Исправлено
- **CANable (SLCAN), запись приложения по UDS:** с версии 2.0.3 скорость упала примерно до 3,9 КБ/с — перед каждым запросом программа 0,1 с ждала пустой порт. Ожидание убрано.
- **VAS 6154 / VNCI:** если VCI отключился посреди прошивки на драйвере 30 и новее, сообщение советует перейти на драйвер 27.2, а не запускать ту же прошивку заново.
- **Отчёт о проблеме:** в архив попадают журналы и того драйвера D-PDU, что идёт вместе с программой.

### 🇬🇧 Added
- **D-PDU driver 27.2 included (Windows):** it sits in `dpdu/VW_PDUAPI_27.2` next to the program and is picked by default for a VAS 6154 / VNCI. On connect the driver itself writes firmware of its version into the adapter (about 30 seconds) — do not unplug the adapter until it finishes. This is safe: ODIS writes its own version back into the adapter the next time it connects. The adapter's USB driver (the VAS 6154 add-on) has to be installed on the PC.
- **VAS 6154 / VNCI:** while ODIS or VCTool is running, ContiTool does not connect to the adapter and says what to close.

### 🇬🇧 Changed
- **D-PDU drivers 30 and newer:** work on them is unstable at the moment — the adapter hangs partway through a UDS flash, around block 550 of 2975. Only 27.2 runs without asking; any other version needs a separate tick in the Connection dialog.
- **VAS 6154 / VNCI:** the reconnect to the VCI during a long transfer, added in 2.0.3b, is removed: it did not prevent the hang.

### 🇬🇧 Fixed
- **CANable (SLCAN), application write over UDS:** since 2.0.3 the speed had dropped to about 3.9 KB/s — before every request the program waited 0.1 s on an empty port. The wait is gone.
- **VAS 6154 / VNCI:** when the VCI drops off mid-flash on a driver 30 or newer, the message says to switch to driver 27.2 instead of running the same flash again.
- **Problem report:** the archive also takes the logs of the D-PDU driver that comes with the program.

## 2.0.3b — 2026-11-10

### 🇷🇺 Добавлено
- **Прошивка из ODX:** кроме `.frf` ContiTool принимает обычный файл ODIS `FL_…_S.odx` («Файл → Прошить FRF / ODX ODIS…»). Проверки те же: подпись, CRC и список блоков, для которых файл предназначен.

### 🇷🇺 Исправлено
- **VAS 6154 / VNCI, запись приложения по UDS:** VCI переставал отвечать примерно на 553-м блоке из 2975. Теперь во время длинной передачи ContiTool переподключается к VCI между блоками задолго до этой точки, блок этого не замечает.
- **VAS 6154 / VNCI:** если VCI всё же отключился посреди прошивки, ContiTool прямо пишет, что делать, вместо обещания «продолжить программным путём».
- **VAS 6154 / VNCI:** каналы драйвера закрываются в том же порядке, что у ODIS.

### 🇬🇧 Added
- **Flashing from ODX:** besides `.frf`, ContiTool takes a plain ODIS `FL_…_S.odx` file (“File → Flash an ODIS FRF / ODX…”). Same checks: signature, CRC and the list of ECUs the file is meant for.

### 🇬🇧 Fixed
- **VAS 6154 / VNCI, application write over UDS:** the VCI stopped answering around block 553 of 2975. During a long transfer ContiTool now reconnects to the VCI between blocks well before that point; the ECU does not notice.
- **VAS 6154 / VNCI:** if the VCI still drops off mid-flash, ContiTool says plainly what to do instead of promising to "continue on the software path".
- **VAS 6154 / VNCI:** driver links are closed in the same order as ODIS closes them.

## 2.0.3a — 2026-11-10

### 🇷🇺 Изменено
- **VAS 6154 / VNCI, запись приложения по UDS:** канал аппаратного ISO-TP открывается с теми же параметрами связи, что ставит ODIS-E для шлюза по своим ODX-данным: таймауты P2/P3, ожидание `7F xx 78`, повтор при `7F xx 21`, TesterPresent. Сам VCI запросы не повторяет — как у ODIS во время передачи блоков.
- **VAS 6154 / VNCI:** о новых данных драйвер сообщает сам, как в ODIS, вместо опроса каждые полмиллисекунды. Канал отправки RAW CAN работает как раньше.

### 🇬🇧 Changed
- **VAS 6154 / VNCI, application write over UDS:** the hardware ISO-TP link opens with the same communication parameters ODIS-E sets for the gateway from its ODX data: P2/P3 timeouts, waiting on `7F xx 78`, repeating on `7F xx 21`, TesterPresent. The VCI does not repeat requests on its own — as in ODIS while blocks are transferred.
- **VAS 6154 / VNCI:** the driver reports new data by itself, as for ODIS, instead of being polled every half millisecond. The RAW CAN send link works as before.

## 2.0.3 — 2026-11-10

### 🇷🇺 Исправлено
- **Отчёт о проблеме:** в архив больше не попадают файлы ключей (папка `ContiTool_keys`, `*.pem`, JSON с закрытым ключом). FAZIT и VIN скрываются и в имени папки блока, путь к домашней папке заменяется на `~`.
- **Изменённый DataFlash считался уже записанным** после записи параметрии по CAN: «Записать в блок» писал только CodeFlash.
- **Запись только загрузочных блоков CodeFlash** заканчивалась ошибкой сверки по адресу 0xC100 при верной записи, и блок оставался в RAM-Loader.
- **Закрытие программы во время операции** обрывало её на середине. Теперь программа ждёт, пока операция остановится (запись во Flash — пока закончится), и закрывается сама.
- **Остановка во время записи:** журнал записи теперь верно показывает, что запись выполнена; при восстановлении выводится предупреждение об оставленном инженерном загрузчике.
- **VAS 6154 / VNCI:** чтение и запись могли оборваться после пересоздания канала отправки и при повторной ошибке кадра во время чтения.
- **Блок в загрузчике (приложение стёрто):** чтение памяти завершалось ошибкой, а CodeFlash такого блока не опознавался как дамп шлюза.
- **Восстановление одного DataFlash:** владелец сверяется по VCRN, раньше сравнить было нечем.
- **Редактор профилей движения:** сохранение без изменений меняло кольцо кнопки руля; сохранение во время «Определить нажатие по CAN» теряло правки; нехватка свободного входа под кнопку приводила к сбою вместо сообщения.
- Кнопки экрана блока оставались активными во время операции; результаты операции (DTC, SWaP, считанный загрузчик) попадали в другой блок, открытый до её конца.
- **Windows:** пути со скобками, `#` и `~` портились в командной строке и при перетаскивании файла.
- Ключ RSA строкой из 256 hex-цифр не принимался в сборках для macOS и Linux.
- **Командная строка:** `set-rsa-key --target fbl` менял ключ SWaP в DataFlash; `sign-fsc` принимал FeC и время, не помещающиеся в 32 бита; в сборке без консоли команды не выполнялись.

### 🇷🇺 Изменено
- **Командная строка:** параметры, которые раньше молча игнорировались (`--mfl-key` без `--button-mode`, `--fpa-preset` без `--auto-parameterize` и подобные), теперь дают ошибку с названием нужного параметра.
- **CAN-терминал, режим UDS:** ID больше 7FF отклоняется с сообщением; раньше такой запрос уходил 11-битным кадром.
- При запуске через `python -m contitool` папка `contitool_runs` создаётся в текущей папке, а не внутри установленного пакета.

### 🇬🇧 Fixed
- **Problem report:** key files no longer go into the archive (the `ContiTool_keys` folder, `*.pem`, a JSON holding a private key). FAZIT and VIN are hidden in the gateway folder name too, and the home folder path becomes `~`.
- **An edited DataFlash counted as already written** after a dataset write over CAN: “Write to ECU” wrote CodeFlash only.
- **Writing only the boot blocks of CodeFlash** ended in a readback mismatch at 0xC100 after a correct write, leaving the ECU in the RAM-Loader.
- **Quitting during an operation** cut it off halfway. ContiTool now waits for the operation to stop (a flash write — to finish) and then quits by itself.
- **Stopping during a write:** the write log now correctly says the write was performed; a restore warns that the engineering bootloader stays in the ECU.
- **VAS 6154 / VNCI:** a read or write could break off after the send link was reopened, or on a second frame error during a read.
- **ECU in its bootloader (application erased):** the memory read ended in an error, and such a CodeFlash was not recognised as a gateway dump.
- **Restoring DataFlash alone:** the owner is checked by VCRN; there used to be nothing to compare.
- **Driving-profile editor:** saving with nothing changed altered the wheel-button ring; saving during “Detect press over CAN” lost the edits; no free input for a button caused a crash instead of a message.
- ECU-screen buttons stayed enabled during an operation; the results of an operation (DTCs, SWaP, the bootloader read back) went to another gateway opened before it ended.
- **Windows:** paths with brackets, `#` or `~` were corrupted on the command line and on file drop.
- An RSA key given as a 256-digit hex string was refused in the macOS and Linux builds.
- **Command line:** `set-rsa-key --target fbl` changed the SWaP key in DataFlash; `sign-fsc` took a FeC or time that does not fit in 32 bits; commands did not run in a build without a console.

### 🇬🇧 Changed
- **Command line:** options that used to be silently ignored (`--mfl-key` without `--button-mode`, `--fpa-preset` without `--auto-parameterize` and the like) are now an error naming the option they need.
- **CAN terminal, UDS mode:** an ID above 7FF is refused with a message; such a request used to go out as an 11-bit frame.
- Started with `python -m contitool`, the `contitool_runs` folder is created in the working folder, not inside the installed package.

## 2.0.2b — 2026-11-10

### 🇷🇺 Добавлено
- **Прошивка FRF ODIS по UDS** («Файл → Прошить FRF ODIS…»). Приложение из FRF идёт с его собственной подписью, поэтому его принимает и заводской загрузчик — без RAM-Loader и без инженерного загрузчика, как у ODIS. Подпись FRF ContiTool сначала проверяет сам ключом загрузчика этого блока (из его последнего чтения, без чтения — заводским; если ключ в блоке заменён своим, FRF ODIS он не примет): с неверной подписью FRF не прошивается и блок не стирается. Затем сверяет номер детали, версию ПО и оборудование блока со списками допуска FRF: на другое оборудование не прошивает, а то, на что ODIS не стал бы лить, — только после подтверждения. Серийник тестера в отпечатке пишется нулевым.
- **Лечение закрытого входа в RAM-Loader без бэкапа:** в окне лечения можно выбрать FRF вместо CodeFlash этого блока.
- FRF длиннее 727 369 Б (например, 3Q0907530BF 5585) ContiTool пока не расшифровывает и говорит об этом сразу.

### 🇷🇺 Изменено
- **Шайба 4MOTION Active Control.** В редакторе профилей шайбу можно добавить так, как она настроена в заводском датасете Tiguan 2019: положения Snow, On-road, Offroad и Offroad Individual. Шайба заменяет кнопку MODE на консоли. Нужны сама шайба и FEC 10001400, 10001800, 10001900.
- Слот 9 профилей теперь Offroad Individual (ID 0x0B), как в Tiguan; раньше там был неподтверждённый ID 0x09.
- **Меньше лишних чтений перед записью.** Перед записью читается только та область, которая пишется, после — проверка чтением. Полная копия памяти снимается, только если этот блок ещё ни разу не читался целиком: остальные области запись не меняет, а их копия уже лежит в папке блока. Запись DataFlash или загрузчика стала примерно на минуту короче.
- **Окно «Подключение к блоку»** больше не меняет размер и не прокручивается вбок: длинные строки переносятся, путь к папке сокращается.
- **Изменена только параметрия — пишется штатно.** Если в DataFlash правились только датасеты, панель изменённых дампов предлагает «Записать параметрию по CAN» (UDS, с проверкой SWaP и кодировки) вместо записи всего DataFlash через RAM-Loader.
- **Страница «Параметрирование»:** запись по CAN, экспорт, импорт ODIS и паспорт собраны в один блок наверху, проверка кнопки руля — в блоке профилей.

### 🇷🇺 Исправлено
- **Windows: 2.0.2 и 2.0.2a не запускались** с ошибкой «The procedure entry point CRYPTO_calloc could not be located … libssl-3-x64.dll», если другая программа оставила в System32 несовместимую копию OpenSSL. Её подхватывала проверка обновлений через Qt. Теперь ContiTool при запуске загружает свою копию OpenSSL, и чужая из System32 не используется.
- **Редактор профилей движения переделан по прошивке шлюза.** Магнитола получает профиль, если в слоте записан его ID и для слота активен FEC. Раньше выключение профиля в редакторе меняло только маску запоминаемых профилей (S030), и профиль в меню оставался; заодно редактор ставил биты в S070, которые на самом деле включают показ смены профиля на приборной панели. Теперь выключение убирает профиль из меню, повторное включение возвращает слот как был, S070 не трогается. Для профилей, выключенных намеренно, ContiTool больше не просит «настроить параметрию под включённые функции».
- Слот Individual определяется по ID профиля, а не по S015 (это число пользователей персонализации).
- Статус FEC в блоке (`22 3C 00`) считается по тому же правилу, что и в шлюзе.
- Загрузчик другой сборки (например, у блоков с оборудованием 518) принимался за обрезанный DataFlash, и блок показывался «Uflash — нет». Теперь он определяется как загрузчик со статусом «сборка не распознана»; менять его ContiTool по-прежнему не берётся.
- **VAS 6154 / VNCI: запись CodeFlash обрывалась на середине** (#18). Пока программа ждала, что питание блока выключат и включат (NRC 0x37), запросы без ответа переводили адаптер с аппаратного ISO-TP на передачу по одному кадру, а так VCI перестаёт отправлять примерно на 125-тысячном кадре. Теперь ожидание не трогает аппаратный ISO-TP. Если он всё же не работает, запись отказывается до стирания.
- **Адаптер J2534 под видом VAS 6154** (#17). Драйвер VW D-PDU подключает и чужие драйверы J2534 (например, OpenVCX32 у VCX). Через такой драйвер raw CAN нет, и из потока памяти доходит примерно каждый пятый кадр, поэтому чтение падало через 20 секунд с ошибкой «Stream … stopped». Теперь журнал и отчёт о проблеме называют модуль D-PDU, к которому подключились. Проверка связи предупреждает, что это не VAS 6154, а вход в RAM-Loader отказывается сразу, до каких-либо действий с блоком. Если тот же адаптер установлен и как J2534 с 64-разрядным драйвером, программа предлагает выбрать его напрямую; 32-разрядные драйверы J2534 ContiTool не загружает.

### 🇬🇧 Added
- **Flashing an ODIS FRF over UDS** ("File → Flash an ODIS FRF…"). The application from the FRF goes in with the FRF's own signature, so the factory bootloader takes it too — no RAM-Loader and no engineering bootloader, as with ODIS. ContiTool first verifies the FRF's signature itself with this ECU's bootloader key (from its latest read, the factory key without one; a bootloader whose key was replaced with your own will not take an ODIS FRF): an FRF with a bad signature is refused before anything is erased. Then it checks the ECU's part number, software version and hardware against the FRF's lists: it never flashes other hardware, and what ODIS would not flash only after a confirmation. The tester serial in the fingerprint is written as zero.
- **A closed RAM-Loader entry cured without a backup:** the cure dialog takes an FRF instead of this ECU's CodeFlash.
- FRFs longer than 727,369 B (3Q0907530BF 5585, for one) cannot be decrypted yet; ContiTool says so straight away.

### 🇬🇧 Changed
- **4MOTION Active Control knob.** The profile editor can add the knob as the factory dataset of a 2019 Tiguan has it: positions Snow, On-road, Offroad and Offroad Individual. The knob replaces the console MODE button. It needs the knob itself and FECs 10001400, 10001800, 10001900.
- Profile slot 9 is now Offroad Individual (ID 0x0B), as in the Tiguan; it used to be an unconfirmed ID 0x09.
- **Fewer redundant reads before a write.** A write reads only the area it writes, then reads it back to verify. A full memory copy is taken only for a gateway that was never read completely: the other areas do not change, and their copy is already in the gateway's folder. A DataFlash or bootloader write is about a minute shorter.
- **The ECU connection dialog** keeps its size and never scrolls sideways: long lines wrap, the folder path is shortened.
- **Only the datasets changed — written the standard way.** When only datasets were edited in DataFlash, the changed-dumps bar offers “Write datasets over CAN” (UDS, with the SWaP and coding check) instead of writing the whole DataFlash through the RAM-Loader.
- **Parameterization page:** write over CAN, export, ODIS import and passport sit together in one block at the top; the wheel-button test moved into the profiles block.

### 🇬🇧 Fixed
- **Windows: 2.0.2 and 2.0.2a did not start** with “The procedure entry point CRYPTO_calloc could not be located … libssl-3-x64.dll” when another program had left an incompatible OpenSSL copy in System32. The update check through Qt picked it up. ContiTool now loads its own OpenSSL at start, so the copy in System32 is never used.
- **The driving-profile editor now follows the gateway firmware.** The head unit is offered a profile when its slot holds the profile ID and the slot's FEC is active. Switching a profile off used to change only the remembered-profile mask (S030), so the profile stayed in the menu, and the editor also set S070 bits, which really turn on the cluster's profile-change pop-up. Now switching off takes the profile out of the menu, switching it on again restores the slot as it was, and S070 is left alone. ContiTool no longer asks to “configure the datasets for enabled features” for profiles switched off on purpose.
- The Individual slot is found by its profile ID, not by S015 (the number of personalisation users).
- The FEC status read from the ECU (`22 3C 00`) uses the gateway's own rule.
- A bootloader of another build (ECUs with hardware 518, for one) was taken for a cut DataFlash and the ECU showed “Uflash — missing”. It is now recognised as a bootloader of an unrecognised build; ContiTool still refuses to modify it.
- **VAS 6154 / VNCI: a CodeFlash write broke off halfway** (#18). While the program waited for the ECU to be switched off and on (NRC 0x37), the unanswered requests moved the adapter off its hardware ISO-TP to sending frame by frame, and that way the VCI stops sending at around the 125,000th frame. The wait now leaves the hardware ISO-TP alone. If it does not work anyway, the write is refused before the erase.
- **A J2534 adapter posing as a VAS 6154** (#17). The VW D-PDU driver also connects other vendors' J2534 drivers (OpenVCX32 of a VCX, for one). Through such a driver there is no raw CAN and only about every fifth frame of a memory stream gets through, so a read failed after 20 seconds with “Stream … stopped”. The log and the problem report now name the D-PDU module actually connected. The link check warns that it is not a VAS 6154, and the RAM-Loader entry is refused at once, before anything is done to the ECU. If the same adapter is installed as a J2534 device with a 64-bit driver, the program suggests picking it directly; ContiTool does not load 32-bit J2534 drivers.

## 2.0.2a — 2026-11-09

### 🇷🇺 Исправлено
- **Редактор FPA ломал кнопку MODE и режимы полного привода на машинах с 4Motion.** Заводскую кнопку MODE (вход типа `0x05` с кольцами «дорога» и «бездорожье») он не узнавал и при любом сохранении заменял своей. Теперь кнопки и кольца машины не трогаются никогда — меняются только кнопки, которые добавил сам ContiTool (консоль, руль); режим всплывающего окна (S056) сохраняется как в стоке.

### 🇬🇧 Fixed
- **The FPA editor broke the MODE button and the 4Motion modes on 4Motion cars.** It did not know the car's own MODE button (input type `0x05` with on-road and off-road rings) and replaced it with its own on every save. The car's buttons and rings are now never touched — only the buttons ContiTool adds itself (console, wheel) change; the pop-up mode (S056) stays as in stock.

## 2.0.2 — 2026-11-09

### 🇷🇺 Исправлено
- **Заливка бэкапа на блок, застрявший в загрузчике.** Приложение пишется сразу по UDS — без RAM-Loader и без бэкапа нерабочего блока; владелец сверяется по FAZIT; сброс один, в конце. На `7F 27 37` — сброс, затем просьба передёрнуть питание, дальше без участия.
- **Сверка после заливки** сравнивает с бэкапом всё записанное, включая запись программирования загрузчика (блок 4).
- **Отмена** больше не запускает повтор, не прерывает запись на середине и после отменённого чтения возвращает блок в приложение.
- **000401 после записи DataFlash:** блоки ZDC программируются целиком.
- **000601 после пресета FPA:** пресет больше не меняет метку и год датасета.
- **Запись параметрии по CAN:** вход `27 03/04` вместо несуществующего `27 01`, блоки передачи полного размера.
- **Кодировка 0x0600** согласуется с записанными датасетами, в том числе когда CodeFlash и DataFlash пишутся вместе.
- **Аппаратный ISO-TP VAS 6154 / VNCI** настроен как у ODIS: ответ принимается только с эхом запроса (`76 <блок>`, `71 01 FF00`…), `7F xx 78` и `7F xx 21` обрабатывает адаптер. J2534 тоже сверяет эхо.
- **«Сообщить о проблеме»:** ссылка на заполненное issue укладывается в лимит GitHub; отчёт о внутренней ошибке берёт файлы только последней операции.
- Диалоги прокручиваются на небольших экранах; журнал не пишет «прошит», если записывать было нечего.

### 🇷🇺 Добавлено
- **Лечение молчащего этапа 1 входа в RAM-Loader.** Причина — ненулевой серийник тестера в отпечатке программирования (его пишут ContiTool до 2.0.1e и ODIS). ContiTool предлагает одну перепрошивку приложения по UDS с нулевым серийником из CodeFlash этого блока.
- **«Записать параметрию по CAN» готовит блок:** показывает недостающие функции SWaP и изменения кодировки, активирует SWaP, загружает датасет по UDS, согласует кодировку, предлагает стереть ошибки.
- **Папки по шлюзам:** `contitool_runs` рядом с программой, в нём `<деталь>_<FAZIT>/dumps` (`base_read`, повторные чтения, `…_flashed` с манифестом изменений) и `writes`.
- **После «Записать в блок»** открыты дампы в том виде, в каком они теперь в блоке.
- **Экспорт и импорт параметрии:** каждый заполненный блок ZDC — файлом параметрии ODIS (`.xml`, байт в байт как его пишет ODIS) и `.bin`, плюс вся область параметрии; импорт файла ODIS в DataFlash вместе с номером и версией датасета.
- **Проверка обновлений** — раз в сутки и из меню «Справка».
- **Дампы в отчёте о проблеме** — по галочке; архив выделяется в папке, чтобы перетащить его в issue.

### 🇬🇧 Fixed
- **Writing a backup to a gateway stuck in its bootloader.** The application goes in over UDS at once — no RAM-Loader, no backup of a dead unit; the owner is checked by FAZIT; one reset, at the end. On `7F 27 37`: a reset, then a request to power-cycle, after which it carries on by itself.
- **The check after a restore** compares everything written with the backup, the bootloader's programming record (block 4) included.
- **Cancel** no longer starts a retry, never stops a write halfway, and after a cancelled read hands the gateway back to its application.
- **000401 after a DataFlash write:** ZDC blocks are programmed in full.
- **000601 after an FPA preset:** the preset no longer changes the dataset's tag and year.
- **Writing datasets over CAN:** login `27 03/04` instead of the non-existent `27 01`, full-size transfer blocks.
- **Coding 0x0600** is aligned with the written datasets, also when CodeFlash and DataFlash are written together.
- **VAS 6154 / VNCI hardware ISO-TP** is set up as ODIS sets it: an answer counts only when it echoes the request (`76 <block>`, `71 01 FF00`…); `7F xx 78` and `7F xx 21` are handled by the adapter. J2534 checks the echo too.
- **"Report a problem":** the prefilled issue link stays within GitHub's limit; an internal-error report takes only the last operation's files.
- Dialogs scroll on small screens; the log no longer says "programmed" when nothing was written.

### 🇬🇧 Added
- **Cure for a silent stage 1 of the RAM-Loader entry.** The cause is a non-zero tester serial in the programming fingerprint (written by ContiTool before 2.0.1e and by ODIS). ContiTool offers one reflash of the application over UDS with a zero serial, from this ECU's CodeFlash.
- **"Write datasets over CAN" prepares the ECU:** shows the missing SWaP features and the coding changes, activates the SWaP, uploads the datasets over UDS, aligns the coding, offers to clear the trouble codes.
- **Per-gateway folders:** `contitool_runs` next to the program, holding `<part>_<FAZIT>/dumps` (`base_read`, later reads, `…_flashed` with a manifest of changes) and `writes`.
- **After "Write to ECU"** the loaded dumps are what the ECU now holds.
- **Dataset export and import:** every populated ZDC block as an ODIS parameterization file (`.xml`, byte for byte as ODIS writes it) and as `.bin`, plus the whole dataset area; an ODIS file imports into DataFlash with its dataset number and version.
- **Update check** — once a day and from the Help menu.
- **Dumps in a problem report** — when ticked; the archive is selected in its folder, ready to drag into the issue.

## 2.0.1e — 2026-11-09

По отчётам на 2.0.1d: после записи CodeFlash блок замолкал на входе в RAM-Loader, а запись через VAS 6154 / VNCI обрывалась на середине.
From the 2.0.1d reports: after a CodeFlash write the gateway went silent on the RAM-Loader entry, and writing through a VAS 6154 / VNCI broke off halfway.

### 🇷🇺 Исправлено
- **После записи CodeFlash через ContiTool блок переставал отвечать на входе в RAM-Loader** — и сверка записанного, чтение и следующая запись на нём не проходили. Причина — наш отпечаток программирования: в `2E F15A` ContiTool до 2.0.1d писал серийник тестера `01 02 03 04 05 06`. Загрузчик хранит отпечаток последней записью F15B, а ответ на подготовительное чтение входа выходит за его буфер и кладёт байты этой записи на служебные ячейки, в том числе на флаг «не отвечать». Теперь серийник нулевой, как в заводской записи. *(Поправка: «перепрошивка через ODIS лечит» неверно — ODIS пишет свой серийник и с ненулевым тоже закрывает вход; см. 2.0.2.)*
- **Блоки, уже прошитые старой версией, вход по-прежнему не пускают.** Без ответа на первое подготовительное чтение вход не срабатывает, поэтому ContiTool останавливается до отправки ключа и записывает F15B блока в отчёт. *(Поправка: ODIS такой блок не лечит; лечение — одна перепрошивка приложения по UDS с нулевым серийником, см. 2.0.2.)*
- **Объяснение молчания из 2.0.1d было неверным.** Байт, который мы считали проверочным, во всех рабочих журналах равен нулю. Пересборка запроса под блок удалена.
- **Аппаратный ISO-TP адаптера не включался вообще никогда — из-за нашей ошибки.** Номер объекта, равный нулю, проверялся как «драйвер не знает такого имени», а в MDF Volkswagen нулями пронумерованы как раз шина `ISO_11898_2_DWCAN` и контакт `HI`. Поэтому ContiTool каждый раз решал, что драйвер не поддерживает ISO-TP, и писал старым путём: по одному обращению к адаптеру на каждый кадр CAN. Отсюда и 0,9 КБ/с, и обрыв записи на середине — VAS 6154 / VNCI перестаёт подтверждать отправку примерно на 125-тысячном кадре и перезапускает свою службу, а записи приложения нужно около 220 тысяч. Переоткрытие канала это не лечило: адаптер считает обращения на модуль, а не на канал.
- **Настройки UDS-канала выровнены по ODIS.** Флаг создания канала `0x40` и `CP_ModifyTiming=1` — как в журнале драйвера собственной сессии ODIS-E на этом же адаптере.
- **Видно, почему запись идёт без ISO-TP адаптера.** Если аппаратный ISO-TP не включился, причина (например, «3E 00: нет ответа» или какого объекта не хватает) пишется в журнал и в результат записи. Перед записью большого объёма без ISO-TP ContiTool предупреждает, что такая запись у этого адаптера обычно обрывается на середине.

### 🇬🇧 Fixed
- **After a CodeFlash write through ContiTool the gateway stopped answering on the RAM-Loader entry** — so verifying the write, reading and the next write on it all failed. The cause was our programming fingerprint: up to 2.0.1d ContiTool wrote the tester serial `01 02 03 04 05 06` in `2E F15A`. The bootloader keeps the fingerprint as the last F15B record, and the answer to the entry's staging read overruns its buffer and lands bytes of that record on its state cells, the suppress-response flag among them. The serial is now zero, as in the factory record. *(Correction: "a reflash through ODIS cures it" is wrong — ODIS writes a serial of its own, and a non-zero one closes the entry too; see 2.0.2.)*
- **Gateways already flashed by an older version still refuse the entry.** Without the answer to the first staging read the entry does not work, so ContiTool stops before sending the key and puts the gateway's F15B into the report. *(Correction: ODIS does not cure such a gateway; the cure is one reflash of the application over UDS with a zero serial, see 2.0.2.)*
- **The 2.0.1d explanation of the silence was wrong.** The byte we took for a gate is zero on every working log. Rebuilding the request for the gateway is gone.
- **The adapter's hardware ISO-TP never came up at all — because of a bug of ours.** An object id of zero was tested as "this driver does not know the name", and the Volkswagen MDF numbers exactly the `ISO_11898_2_DWCAN` bus and the `HI` pin zero. So ContiTool decided every time that the driver had no ISO-TP and wrote the old way: one request to the adapter per CAN frame. That is where the 0.9 KB/s and the write breaking off halfway came from — a VAS 6154 / VNCI stops confirming sends at around the 125,000th frame and restarts its service, while an application write needs some 220,000. Reopening the link did not help: the adapter counts requests per module, not per link.
- **The UDS link settings now match ODIS.** Link-create flag `0x40` and `CP_ModifyTiming=1`, as in the driver log of ODIS-E's own session on this very adapter.
- **It shows why a write runs without the adapter's ISO-TP.** When the hardware ISO-TP does not come up, the reason (e.g. "3E 00: no answer", or which object is missing) goes into the log and the write result. Before a large write without ISO-TP, ContiTool warns that such a write usually breaks off partway on this adapter.

## 2.0.1d — 2026-11-09

По отчётам на 2.0.1b и 2.0.1c: медленная запись через VNCI и обрыв на середине, блоки, оставшиеся в загрузчике, и молчание при входе в RAM-Loader.
From the 2.0.1b and 2.0.1c reports: slow VNCI writes that broke off halfway, gateways left in the bootloader, and silence on the RAM-Loader entry.

### 🇷🇺 Исправлено
- **Запись CodeFlash через VAS 6154 / VNCI шла 0,9 КБ/с и обрывалась ошибкой «очередь отправки VCI переполнена».** Каждый кадр CAN был отдельным обращением к VCI по сети (~7 мс), так что блок 514 байт уходил 74 обращениями и почти всё время уходило на дорогу до адаптера, а не на запись. Теперь вся сессия программирования идёт одним каналом через ISO-TP самого VCI, как у ODIS: блок — одно обращение, кадры нарезает и Flow Control обрабатывает сам адаптер. Так же загружаются наборы ZDC. Если ISO-TP адаптера откажет на каком-то запросе, этот запрос уходит повторно обычным путём, и запись продолжается — блок не остаётся стёртым.
- **«Очередь отправки VCI переполнена» говорилось не о том.** Очередь не переполнялась: после ~125 тысяч кадров на одном канале VCI переставал подтверждать отправку и перезапускал свою службу. Канал сырого CAN теперь переоткрывается между пакетами каждые 20 000 кадров (между операциями — от 5 000), а сообщение называет обе настоящие причины: кадр никто не подтверждает на шине (питание блока, провода, терминатор 120 Ом) или завис сам VCI.
- **Мёртвый канал больше не ждёт таймаут на каждом кадре.** Ожидание отправки кадра снова 1 с, а после отказа канала следующие кадры отклоняются сразу, без минут ожидания в повторах вокруг сброса.
- **Блок, оставшийся в загрузчике FBL после записи, больше не считается успехом.** `10 03 → 50 03` отвечает и загрузчик, поэтому работа приложения теперь подтверждается чтением `F197` или `0600` — этих идентификаторов в таблице загрузчика нет. Это касается и чтения/бэкапа: если исправный блок после операции остался в FBL, это ошибка, а не «готово».
- **Блок в загрузчике FBL распознаётся.** После оборванной записи (`10 03 → 7F 10 7E`) и после включения со стёртым приложением (загрузчик в Default Session) проверка связи, вход в RAM-Loader, сбросы и запись проходят штатно. Отказ предусловий программирования (`27 03`, `31 01 0203`) больше не останавливает вход — решает ответ на `10 02`, как в 2.0.1c.
- **Вход в RAM-Loader на блоках, где он молчал.** Ответ на подготовительное чтение не помещается в буфер загрузчика, и последние восемь байт ложатся на его служебные ячейки; одну из них загрузчик проверяет и, если она не подходит, не отвечает вовсе. Значение берётся из записи F15B, которую переписывает прошивка, — поэтому на одних блоках работало, на других нет, а перепрошивка «лечила». Если проверенная последовательность осталась без ответа, ContiTool читает идентификаторы этого блока и собирает запрос так, чтобы на служебные ячейки легли допустимые значения. Байт проверки и прочитанные длины сохраняются в отчёте.
- **В отчёт о проблеме попадают журналы драйвера, через который шла работа.** Раньше, если за время операции новых журналов не было, подкладывались два последних файла любого драйвера — например, VCTool часовой давности вместо ODIS-S.
- J2534: ответ сверяется с запросом, запоздавшие ответы отбрасываются, ожидание после `7F xx 78` — честные P2/P2*.

### 🇷🇺 Добавлено
- **Кнопка «Залить бэкап…»** на карточке блока на стартовом экране.
- **Блок в загрузчике виден сразу.** «Проверить связь» показывает «Блок отвечает (в режиме загрузчика FBL)», а «Считать блок» на таком блоке предупреждает, что основная прошивка не запущена, и предлагает залить бэкап.
- **Напоминание обновить прошивку VAS 6154 / VNCI** — в окне подключения при выборе адаптера и в FAQ.
- Аппаратный ISO15765 для прошивки через адаптеры J2534 и отправка Consecutive Frame пачкой.
- **«Создать отчёт…» открывает форму issue «Проблема» уже заполненной** — операция, ошибка, окружение и журнал разложены по полям; остаётся описать, что делали, и перетащить архив.

### 🇷🇺 Лицензия и репозиторий
- **У ContiTool появилась лицензия:** PolyForm Noncommercial 1.0.0 с дополнительными условиями. Код открыт; бесплатно для личного и некоммерческого использования и для платного ремонта и диагностики; продавать программу, копии и доступ к ней нельзя; доработанные версии — только с открытым исходником на тех же условиях и с указанием автора. Подробно — в `LICENSE` и README.
- Тексты лицензий ContiTool и сторонних компонентов (Qt / PySide6 и python-can под LGPL-3.0 и др., `THIRD_PARTY_NOTICES.md`) теперь лежат в каждой сборке.
- В репозитории: формы issue («Проблема», «Предложение»), Discussions для вопросов, `CONTRIBUTING.md`, `SECURITY.md` с приватной отправкой уязвимостей и правила поведения.

### 🇬🇧 Fixed
- **Writing CodeFlash through a VAS 6154 / VNCI ran at 0.9 KB/s and broke off with "the VCI send queue is full".** Every CAN frame was a separate round trip to the VCI over the network (~7 ms), so a 514-byte block took 74 of them and nearly all the time went on reaching the adapter rather than writing. The whole programming session now runs on one link through the VCI's own ISO-TP, as ODIS does: one request per block, with the adapter cutting the frames and handling Flow Control itself. ZDC datasets are uploaded the same way. Should the adapter's ISO-TP fail on a request, that request goes again on the regular path and the write carries on — the gateway is not left erased.
- **"The VCI send queue is full" was about something else.** No queue overflowed: after ~125,000 frames on one link the VCI stopped confirming sends and restarted its service. The raw CAN link is now reopened between packets every 20,000 frames (from 5,000 between operations), and the message names both real causes: nothing on the bus acknowledges the frame (ECU power, wiring, 120 Ω terminator), or the VCI itself hung.
- **A dead link no longer waits out a timeout on every frame.** A frame send waits 1 s again, and once the link has failed the next frames are refused at once instead of minutes of waiting in the retries around a reset.
- **A gateway left in its FBL bootloader after a write is no longer reported as success.** The bootloader answers `10 03 → 50 03` too, so a running application is now confirmed by reading `F197` or `0600`, which the bootloader's table does not have. The same goes for reads and backups: a healthy gateway left in FBL afterwards is an error, not "done".
- **A gateway in its FBL bootloader is recognised.** After an interrupted write (`10 03 → 7F 10 7E`) and after power-up with an erased application (bootloader in Default Session), the link check, RAM-Loader entry, resets and writes work as usual. A refused programming precondition (`27 03`, `31 01 0203`) no longer stops the entry — the answer to `10 02` decides, as in 2.0.1c.
- **RAM-Loader entry on gateways where it stayed silent.** The answer to the staging read does not fit the bootloader's buffer, and its last eight bytes land on the bootloader's own state cells; it checks one of them and, if the value is wrong, does not answer at all. That value comes from the F15B record, which a flash rewrites — which is why it worked on some gateways and not others, and why a reflash "cured" it. When the verified sequence goes unanswered, ContiTool reads this gateway's identifiers and lays the request out so the state cells receive acceptable values. The checked byte and the lengths read go into the report.
- **Problem reports carry the logs of the driver the operation ran on.** When no new log had been written during the operation, the last two files of any driver were taken instead — for example VCTool logs from an hour earlier in place of ODIS-S.
- J2534: answers are matched to their request, late answers are dropped, and the wait after `7F xx 78` uses proper P2/P2*.

### 🇬🇧 Added
- **A "Write backup…" button** on the bench ECU card of the start screen.
- **A gateway in the bootloader shows at once.** "Check link" reports "ECU answers (in FBL bootloader mode)", and "Read ECU" on such a gateway warns that the main firmware is not running and offers to write a backup.
- **A reminder to update the VAS 6154 / VNCI firmware** — in the connection dialog when that adapter is chosen, and in the FAQ.
- Hardware ISO15765 for flashing through J2534 adapters, and Consecutive Frames sent in batches.
- **"Create report…" opens the "Problem" issue form already filled in** — operation, error, environment and log each in their own field; describe what you did and drag the archive in.

### 🇬🇧 License & repository
- **ContiTool now has a license:** the PolyForm Noncommercial 1.0.0 with Additional Terms. The code is open; it is free for personal and noncommercial use and for paid repair and diagnostics; selling the program, copies of it or access to it is not allowed; changed versions only with their source open under the same terms and with the author credited. Details in `LICENSE` and the README.
- The license texts of ContiTool and of the bundled components (Qt / PySide6 and python-can under the LGPL-3.0, and others — `THIRD_PARTY_NOTICES.md`) now ship in every build.
- In the repository: issue forms ("Problem", "Feature request"), Discussions for questions, `CONTRIBUTING.md`, `SECURITY.md` with private vulnerability reporting, and a code of conduct.

## 2.0.1c — 2026-11-09

По отчётам на 2.0.1b: адаптеры, которые отказывают в сыром CAN.
From the 2.0.1b reports: adapters that refuse raw CAN.

### 🇷🇺 Исправлено
- **`PDUCreateComLogicalLink: D-PDU error 0x01` сразу после удачного подключения модуля.** ContiTool выбирал модуль по тому, что тот **принял подключение**, — а это ничего не доказывает: чужой драйвер J2534 подключается спокойно и отказывает уже на сыром канале CAN. Теперь канал открывается внутри перебора, и модуль считается нужным, только когда связь реально поднялась; не поднялась — берётся следующий кандидат.
- **Любой отказ в сыром канале объясняется словами**, с именем адаптера и кодом, вместо голого `0x01` или `0x50`. Раньше понятный текст показывался только для `0x50`.
- Если кандидат один, показывается его собственная причина, а не обобщённая сводка: при нескольких кандидатах сводка дополнена причиной последнего.

### 🇷🇺 Добавлено
- **Запасной режим для адаптеров без RawMode.** Часть VAS 6154 / VNCI (в том числе вполне настоящих) отказывает в сыром канале CAN — отказ приходит от самого адаптера, на всех драйверах. Для них ContiTool теперь пробует связь в стиле ODIS: по одному каналу на пару идентификаторов (`0x710/0x77A` и `0x6F0/0x6F1`), с адресацией через таблицу URID. Идентификаторы объектов не захардкожены — программа спрашивает их у драйвера по имени.
- **Запасной режим проверяет сам себя.** После открытия каналов отправляется один `10 03`, и без ответа адаптер честно объявляется неподдерживаемым. Открыться — ещё не значит работать: это защита от «наполовину работающей» сессии.

### 🇷🇺 Известно
- Запасной режим **не проверен на железе**: ни один адаптер без RawMode нам пока недоступен. На адаптерах, где сырой CAN работает, путь кода недостижим и ничего не меняет. Отчёты с результатом приветствуются.

### 🇬🇧 Fixed
- **`PDUCreateComLogicalLink: D-PDU error 0x01` right after the module connected.** ContiTool picked the module that **accepted a connection**, which proves nothing: another vendor's J2534 driver connects happily and only then refuses the raw CAN channel. The links are now opened inside the candidate loop, so a module counts as the right one only once communication is actually up; if it is not, the next candidate is tried.
- **Any refusal of the raw channel is now explained in words**, naming the adapter and the code, instead of a bare `0x01` or `0x50`. Before, only `0x50` produced a readable message.
- With a single candidate its own reason is shown instead of a summary; with several, the summary carries the last reason too.

### 🇬🇧 Added
- **A fallback for adapters without RawMode.** Some VAS 6154 / VNCI units — genuine ones included — refuse the raw CAN channel, and the refusal comes from the adapter itself on every driver. For those ContiTool now tries the ODIS-style link: one per identifier pair (`0x710/0x77A` and `0x6F0/0x6F1`), addressed through the URID table. Object ids are not hardcoded; they are asked from the driver by name.
- **The fallback verifies itself.** Once the links are up it sends one `10 03`, and without an answer the adapter is honestly reported as unsupported. Opening is not the same as working, and a half-working session helps nobody.

### 🇬🇧 Known
- The fallback is **not hardware-verified**: no adapter without RawMode is available to us yet. On adapters where raw CAN works the code path is unreachable and changes nothing. Reports welcome.

## 2.0.1b — 2026-11-08

Исправления по отчётам пользователей 2.0.1a: выбор модуля и драйвера D-PDU, удержание связи с VCI.
Fixes from the 2.0.1a user reports: D-PDU module and driver selection, and holding the VCI link open.

### 🇷🇺 Исправлено
- **`PDUModuleConnect: D-PDU error 0x01` на VAS 6154 / VNCI.** Драйвер перечисляет **все** установленные на компьютере модули D-PDU и J2534 — не только VCI — и порядок у него меняется от вызова к вызову. ContiTool брал первый в списке, попадал в чужой драйвер (Softing VAS5054A, XHorse MVCI, Scanmatik, DENSO), тот не находил свою службу на `127.0.0.1:4500` и отвечал `0x01`. Из-за меняющегося порядка это выглядело как случайные сбои: «работает после перезапуска», «работает, только пока открыт монитор CAN». Теперь модуль выбирается: сначала VCI Volkswagen, и если один не подключился — пробуется следующий, а в тексте ошибки перечислены все попытки.
- **Связь с VCI больше не разрывается между операциями.** Раньше канал открывался и закрывался на каждую операцию, то есть выбор модуля переигрывался каждый раз, а драйвер при каждом открытии заново перебирал свои журналы (на одном компьютере это стоило 4,4 с перед подключением). Теперь канал держится открытым, как его держит ODIS, и отдаётся следующей операции. Отдельный поток постоянно вычитывает кадры из драйвера, поэтому простой не оставляет очереди, которую следующая операция разгребала бы вместо своего ответа.
- **Модуль, ответивший неожиданной ошибкой, больше не прячет VCI за собой** — перебор продолжается, а разрыв со стороны VCI (`0x11`) по-прежнему получает повторную попытку через 4 с.
- **Ошибка одного кадра больше не убивает канал.** Результат длиннее одного кадра CAN — штатно повторяемая ошибка (чтение памяти её повторяет), и канал остаётся рабочим.
- **Выход из программы во время записи** больше не закрывает каналы драйвера из-под работающей операции. Запуск из CLI и аварийное завершение теперь тоже закрывают канал: иначе VCI оставался с живым монитором и следующая сессия падала через 2 с.
- **Правка DataFlash больше не откатывает записи, которые шлюз обновил сам.** Пишутся только изменённые вами блоки; блоки, изменившиеся в блоке после бэкапа, остаются как есть; если один и тот же блок изменили и вы, и шлюз — запись останавливается до первой команды стирания и просит снять свежий бэкап. На реальном отчёте пользователя так откатывались два служебных блока NvM (`0xF040`, `0xF080`).
- **Понятная ошибка, когда блок молчит на входе в заводской RAM-Loader.** Раньше показывалось `No CAN frame from 0x77A within 2.5s` — про транспорт, а не про шаг. Теперь прямо сказано: на предыдущие запросы блок ответил, значит связь есть, а чтение памяти по CAN на этом блоке не получилось.
- **В отчёт о проблеме попадает журнал драйвера с ошибкой.** Раньше брался самый старый журнал окна, и отчёт заполнялся трассой *удачного* чтения. Теперь берётся самый свежий, а журнал больше 8 МБ пакуется хвостом — ошибка как раз в конце.

### 🇷🇺 Добавлено
- **Выбор драйвера D-PDU.** Все установленные показываются отдельными строками в окне «Подключение» с вариантом и версией (`OE`, `OS`, `VCTOOL`…). По умолчанию ODIS-E, выбор запоминается. Раньше вариант ODIS-E брался всегда, и если именно он не дружил с адаптером, выхода не было.
- **Свой драйвер рядом с программой.** Папка `dpdu/` рядом с ContiTool сканируется на `PDUAPI*.dll`, найденное показывается первым в списке. Без установки, записи в реестр и прав администратора — для компьютера, где драйвер не установлен или установленный не подходит. 32-разрядные сборки отбрасываются. Сам драйвер ContiTool не распространяет.
- **Версия загрузчика (DID `F180`)** читается вместе с остальной идентификацией: вход в заводской RAM-Loader зависит именно от неё, а не от версии приложения.
- FAQ: нужен ли ODIS (нет, достаточно отдельного пакета VW D-PDU API), как выбрать другой драйвер, как положить свой в `dpdu/`.

### 🇬🇧 Fixed
- **`PDUModuleConnect: D-PDU error 0x01` on a VAS 6154 / VNCI.** The driver lists **every** D-PDU and J2534 module installed on the PC — not just the VCI — in an order that changes between calls. ContiTool took the first entry, reached someone else's driver (Softing VAS5054A, XHorse MVCI, Scanmatik, DENSO), which found no service of its own on `127.0.0.1:4500` and answered `0x01`. Because the order kept changing this looked random: "works after a restart", "works only while the CAN monitor is open". The module is now chosen — Volkswagen VCIs first — the next candidate is tried if one refuses, and the error names every module tried.
- **The VCI link is no longer dropped between operations.** It used to be opened and closed per operation, so the module choice was re-rolled every time and the driver re-scanned its own log files on each open (4.4 s before connecting on one user's PC). The link is now held open the way ODIS holds it and handed to the next operation. A dedicated thread keeps taking frames from the driver, so a quiet spell leaves no backlog for the next operation to chew through before its own answer.
- **A module that fails in an unexpected way no longer hides the VCI behind it** — the search continues, while a VCI-side drop (`0x11`) still gets its retry after 4 s.
- **A single bad frame no longer kills the link.** A result longer than one CAN frame is a normally retried error (memory reads retry it) and the link stays usable.
- **Quitting during a write** no longer closes the driver's links from under a running operation. A CLI run and a crash now close the link too: otherwise the VCI was left with a live monitor and the next session died 2 s in.
- **Editing DataFlash no longer rolls back records the gateway updated itself.** Only the blocks you changed are written; blocks the gateway changed since the backup stay as they are; if you and the gateway changed the same block, the write stops before any erase command and asks for a fresh backup. In a real user report this had rolled back two NvM records (`0xF040`, `0xF080`).
- **A clear error when the ECU stays silent on the factory RAM-Loader entry.** It used to read `No CAN frame from 0x77A within 2.5s`, which names the transport instead of the step. It now says plainly that the ECU answered the requests before it, so the link works, but reading memory over CAN did not succeed on this ECU.
- **A problem report now carries the driver log that holds the error.** The oldest log of the window was taken, filling the report with the trace of a *successful* read. The newest one is taken now, and a log over 8 MB goes in as its tail — the error is at the end.

### 🇬🇧 Added
- **D-PDU driver selection.** Every installed driver is its own row in the Connection window, with its variant and version (`OE`, `OS`, `VCTOOL`…). ODIS-E by default, and the choice is remembered. Before, the ODIS-E variant was always used, with no way out if that was the one your adapter disliked.
- **Your own driver next to the program.** A `dpdu/` folder beside ContiTool is scanned for `PDUAPI*.dll` and whatever is found is listed first — no installation, no registry entry, no administrator rights, for a PC where the driver is missing or the installed one does not fit. 32-bit builds are skipped. ContiTool ships no driver itself.
- **Boot software version (DID `F180`)** is read with the rest of the identification: the factory RAM-Loader entry depends on it, not on the application version.
- FAQ: whether ODIS is needed (no, the standalone VW D-PDU API package is enough), how to pick another driver, how to put your own into `dpdu/`.

## 2.0.1a — 2026-11-08

Заменяет 2.0.1: те же исправления плюс отчёты о проблемах, предупреждение при запуске и FAQ.
Replaces 2.0.1: the same fixes plus problem reports, a startup warning and a FAQ.

### 🇷🇺 Исправлено
- **Запись CodeFlash по UDS.** Пока блок выполняет долгую операцию, он отвечает «ждите» (`7F xx 78`) примерно каждые 2,5 с. ContiTool ждал после такого ответа тоже 2,5 с, и на адаптере с задержкой стирание обрывалось на середине: приложение уже стёрто, а блок остаётся в загрузчике. Теперь после `78` программа ждёт до 6 с (по протоколу блоку положено до 5 с, P2*). CAN-терминал ждёт так же.
- **VAS 6154 / VNCI на драйверах D-PDU 30 и новее.** Каналы теперь закрываются так же, как это делают ODIS и сам драйвер: STOPCOMM на канале отправки, отмена монитора, только потом отключение. Раньше примерно каждая вторая операция падала с `PDU_ERR_COMM_PC_TO_VCI_FAILED` через 2 с после подключения.
- Если VCI всё же разорвал соединение при подключении, ContiTool ждёт 4 с и подключается заново (один раз).

### 🇷🇺 Добавлено
- **Проверка версии драйвера D-PDU до подключения.** При подключении драйвер перепрошивает VCI под свою версию, поэтому версия проверяется заранее. Версии **27.2** и **31.0 / 31.1** работают сразу. Для остальных нужна галочка в окне «Подключение» или флаг `--allow-dpdu-driver` в CLI.
- Версия драйвера D-PDU показывается в списке адаптеров и в `contitool can ports`.
- **Понятная ошибка при обрыве чтения памяти.** Программа пишет, сколько байт пришло до обрыва. Для SLCAN добавлена подсказка: адаптер теряет кадры. Клоны с последовательным портом (CH340 и т. п. на 115200 бод) справляются с UDS, но не с потоком памяти на полной скорости шины.
- **Отчёт о проблеме.** Если операция, проверка связи или CAN-терминал завершились ошибкой, ContiTool предлагает сообщить о проблеме (и в любой момент — «Справка → Сообщить о проблеме…»). Программа собирает архив: журнал программы, файлы операции (без дампов памяти `*.bin`; из `can.jsonl` — начало и конец), журналы драйвера D-PDU за время операции, описание системы и адаптера. Затем открывается страница нового issue на GitHub с уже заполненным текстом. VIN и FAZIT в тексте скрываются.
- **Предупреждение при запуске.** Кому программа не нужна, почему нельзя работать на рабочей машине, кто отвечает за испорченный блок. Без согласия работа не начнётся. Можно скрыть до следующей версии.
- **FAQ** — в README и в «Памятке по стенду»: VNCI не подключается на поддерживаемом драйвере, дешёвые адаптеры, шлюз не отвечает после обрыва чтения, как сообщить о проблеме.

### 🇷🇺 Изменено
- Галочка CAN-терминатора объясняет, что такое резистор 120 Ом и зачем он на столе, и предупреждает, что это только напоминание: программа сама ничего не проверяет. Для VAS 6154 / VNCI и J2534 галочки больше нет: терминатор в них встроен.
- Диалоги подгоняют высоту под текст с переносами: раньше последняя строка могла обрезаться.
- В консольном режиме при ошибке выводится ссылка на GitHub Issues; в заставке — короткое предупреждение.

### 🇬🇧 Fixed
- **CodeFlash write over UDS.** During a long operation the ECU answers "wait" (`7F xx 78`) about every 2.5 s. ContiTool also waited only 2.5 s after it, so on an adapter with some latency an erase could be cut off halfway: the application already erased, the ECU left in its bootloader. ContiTool now waits up to 6 s after a `78` (the ECU may take up to 5 s, P2*). The CAN terminal waits the same way.
- **VAS 6154 / VNCI on D-PDU drivers 30 and newer.** Links are now closed the way ODIS and the driver itself close them: STOPCOMM on the send link, then the monitor is cancelled, and only then the link is disconnected. Before, about every second operation failed with `PDU_ERR_COMM_PC_TO_VCI_FAILED` 2 s after connecting.
- If the VCI still drops the connection while connecting, ContiTool waits 4 s and connects again (once).

### 🇬🇧 Added
- **D-PDU driver version check before connecting.** The driver reflashes the VCI to its own version on connect, so the version is checked beforehand. **27.2** and **31.0 / 31.1** run right away. Other versions need a checkbox in the Connection dialog or `--allow-dpdu-driver` in the CLI.
- The D-PDU driver version is shown in the adapter list and in `contitool can ports`.
- **Clear error when a memory read stream breaks.** ContiTool reports how many bytes arrived before the break. For SLCAN it adds a hint that the adapter loses frames: serial clones (CH340 etc. at 115200 baud) handle UDS but not a memory stream at full bus speed.
- **Problem report.** When an operation, a link check or the CAN terminal fails, ContiTool offers to report it (and any time via Help → Report a problem…). It collects an archive — the program log, the operation's files (no `*.bin` memory dumps; the start and end of `can.jsonl`), the D-PDU driver logs written during the operation, a system and adapter summary — and opens a new GitHub issue with the text filled in. VINs and FAZIT IDs in the text are masked.
- **Startup warning.** Who should not use the program, why not on a working car, who answers for a bricked ECU. Nothing starts without consent; it can be hidden until the next version.
- **FAQ** in the README and in the bench guide: the VNCI does not connect on a supported driver, cheap adapters, the gateway does not answer after a broken read, how to report a problem.

### 🇬🇧 Changed
- The CAN terminator checkbox explains what the 120 Ω resistor is and why the bench needs it, and says it is only a reminder: the program checks nothing itself. For VAS 6154 / VNCI and J2534 it is gone: their terminator is built in.
- Dialogs fit their height to wrapped text: the last line could be cut off before.
- The CLI prints a GitHub Issues link on errors and a short warning in its banner.

## 2.0.0 — 2026-11-08

A complete rewrite: a desktop GUI and a CLI for Continental J533 (`3Q0 907 530`) gateways. See the [v2.0.0 release](https://github.com/perkthefox/mqb_contitool/releases/tag/v2.0.0).

Полностью новая версия: настольное приложение и CLI для шлюзов Continental J533 (`3Q0 907 530`). Подробности — в [релизе v2.0.0](https://github.com/perkthefox/mqb_contitool/releases/tag/v2.0.0).
