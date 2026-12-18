Что случилось / What happened

Tried to read cluster dump resulted on error.

Операция / Operation

Reading 17 Kombi EEL DataFlash (SL 7) (2026-12-18 00:38:51)

Ошибка / Error

Cluster firmware 8V0920856 (SW 2700) rejects UDS 0x23 RAM reads after SA1 (10 4F + 27 03/04 → NRC 0x33 SecurityAccessDenied). On newer Kombi VDD firmware revisions (2018+, e.g. SW 2501), reading the NvM staging buffer via SA1 is locked by firmware, so automatic keyless FD11 SL 7 key extraction over CAN is not yet supported for this SW revision. If you already have a dump of this cluster (e.g. from a programmer or prior backup), open it to reuse its FD11 SL 7 key; to help add support for this firmware, please provide its FRF file or CodeFlash dump.
Окружение / Environment

ContiTool: 2.3.0-rc32
OS: Windows-10-10.0.19045-SP0
Python: 3.12.10
Language: en
Adapter: CANable · slcan · COM6
PySide6: 6.12.1
can: 4.6.1
D-PDU: ContiTool · VW_PDUAPI_27.2 27.2.0, VW_D_PDU_API_OE 30.3.0, VW_D_PDU_API_OS 30.4.0
Последние строки журнала / Last log lines

00:38:04.302  CAN   Auto-scanning RAM for NvM staging buffer and FD11 SL 7 key (0xFEDC0000..0xFEDFFFFF)…
00:38:04.321  ERR   Cluster firmware 8V0920856 (SW 2700) rejects UDS 0x23 RAM reads after SA1 (10 4F + 27 03/04 → NRC 0x33 SecurityAccessDenied). On newer Kombi VDD firmware revisions (2018+, e.g. SW 2501), reading the NvM staging buffer via SA1 is locked by firmware, so automatic keyless FD11 SL 7 key extraction over CAN is not yet supported for this SW revision. If you already have a dump of this cluster (e.g. from a programmer or prior backup), open it to reuse its FD11 SL 7 key; to help add support for this firmware, please provide its FRF file or CodeFlash dump.
── Failed (2.1 s)

── Checking the ECU link
00:38:42.365  INFO  Starting operation: Checking the ECU link
00:38:44.972  STEP  [1/1] Direct probe: FPK_E Cluster (17, 0x714 → 0x77E)
00:38:45.014  CAN    F187 Part number: 8V0920856
00:38:45.033  CAN    F191 Hardware number: 8V0920856
00:38:45.052  CAN    F189 Software version: 2700
00:38:45.072  CAN    F1A3 Hardware version: H21
00:38:45.076  CAN    F197 System name: KOMBI
00:38:45.079  CAN    F190 VIN: WAUB1GFF6KA******
00:38:45.233  CAN    F17C FAZIT: VDD-02401.07.19********
00:38:45.238  CAN    F19E ODX variant: EV_DashBoardVDDMQBAB
00:38:45.242  CAN    F1A2 ODX version: 009068
00:38:45.246  CAN    0600 Coding: 0BED181B3B88CF050281A8001800000000000000
00:38:45.246  INFO  Found ECU [17] 8V0920856 (SW 2700) — Direct CAN · memory access unverified
00:38:45.246  WARN  Kombi unit 8V0920856 (SW 2700) is not officially verified. A UDS response does not confirm Supplier Level 7 (SL 7) access. The firmware may reject DataFlash reads. Check cluster compatibility before writing.
── Done (4.9 s)

── Reading 17 Kombi EEL DataFlash (SL 7)
00:38:49.070  INFO  Starting operation: Reading 17 Kombi EEL DataFlash (SL 7)
00:38:49.071  WARN  Kombi unit 8V0920856 (SW 2700) is not officially verified. A UDS response does not confirm Supplier Level 7 (SL 7) access. The firmware may reject DataFlash reads. Check cluster compatibility before writing.
00:38:49.071  STEP  [1/3] Establishing FD11 Supplier Level 7 (SL 7)
00:38:51.093  CAN   Staging EEL 0x0063 into 0xFEDD5508 buffer (10 60 → 2E FD11 03/04)…
00:38:51.146  CAN   Entering 10 4F + SA1 (27 03/04, +0xB80B) and reading SL 7 record from 0xFEDD5530…
00:38:51.187  CAN   Auto-scanning RAM for NvM staging buffer and FD11 SL 7 key (0xFEDC0000..0xFEDFFFFF)…
00:38:51.210  ERR   Cluster firmware 8V0920856 (SW 2700) rejects UDS 0x23 RAM reads after SA1 (10 4F + 27 03/04 → NRC 0x33 SecurityAccessDenied). On newer Kombi VDD firmware revisions (2018+, e.g. SW 2501), reading the NvM staging buffer via SA1 is locked by firmware, so automatic keyless FD11 SL 7 key extraction over CAN is not yet supported for this SW revision. If you already have a dump of this cluster (e.g. from a programmer or prior backup), open it to reuse its FD11 SL 7 key; to help add support for this firmware, please provide its FRF file or CodeFlash dump.
── Failed (2.2 s)
Архив / Archive

No response

Перед отправкой / Before submitting


Я поискал среди открытых и закрытых issues. I searched open and closed issues.

Блок подключён на столе, а не в машине. The ECU is on a bench, not in a car.
