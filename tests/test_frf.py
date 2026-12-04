"""ODIS FRF: decrypt, read the ODX (application, signature, expected idents), and flash it over UDS."""

from __future__ import annotations

import contextlib
import io
from pathlib import Path
import zipfile

import pytest

from contitool.core.analyzer import split_cflash_or_app
from contitool.core import frf as frf_mod
from contitool.core.constants import STOCK_FBL_MODULUS
from contitool.core.crypto import generate_rsa1024_e3_keypair, sign_fbl_odx_application
from contitool.core.frf import _keystream, frf_ident_problems, read_flash_file, read_frf, read_odx
from contitool.i18n import set_lang

SIG = bytes(range(128))


def _odx(app: bytes, *, sw: str = "5388", sig: bytes = SIG) -> str:
    idents = {"EI_VWSparePartNumbe": ["3Q0907530C ", "3Q0907530AA"], "EI_VWAppliSoftwVersiNumbe": ["5301", "5388"],
              "EI_VWECUHardwNumbe": ["3Q0907530C "], "EI_VWECUHardwVersiNumbe": ["517", "521"]}
    ei = "".join(f"<EXPECTED-IDENT><SHORT-NAME>{k}</SHORT-NAME><IDENT-VALUES>"
                 + "".join(f'<IDENT-VALUE TYPE="A_ASCIISTRING">{v}</IDENT-VALUE>' for v in vals)
                 + "</IDENT-VALUES></EXPECTED-IDENT>" for k, vals in idents.items())
    odx = (f'<?xml version="1.0" encoding="UTF-8"?><ODX><FLASH><ECU-MEMS><ECU-MEM><SHORT-NAME>EMEM_3Q0907530AC{sw}_S'
           "</SHORT-NAME><MEM><FLASHDATAS>"
           '<FLASHDATA ID="EMEM_X.FD_0ERASEDATA"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>01</DATA></FLASHDATA>'
           f'<FLASHDATA ID="EMEM_X.FD_0DATA"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{app.hex().upper()}</DATA></FLASHDATA>'
           "</FLASHDATAS></MEM><SECURITYS>"
           "<SECURITY><SECURITY-METHOD>SA2</SECURITY-METHOD><FW-SIGNATURE>814A0A84</FW-SIGNATURE></SECURITY>"
           f"<SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_S</SECURITY-METHOD><FW-SIGNATURE>{sig.hex()}</FW-SIGNATURE></SECURITY>"
           f"</SECURITYS>{ei}</ECU-MEM></ECU-MEMS></FLASH></ODX>")
    return odx


def _frf(app: bytes, *, sw: str = "5388", sig: bytes = SIG) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(f"FL_3Q0907530AC_{sw}_S.odx", _odx(app, sw=sw, sig=sig))
    plain = buf.getvalue()
    return bytes(a ^ b for a, b in zip(plain, _keystream()))


_real_signature_check = frf_mod.frf_signature_ok


@pytest.fixture(autouse=True)
def _signature_is_sig(monkeypatch):
    """A synthetic FRF carries no VW signature: here SIG counts as the valid one; the real check is tested below."""
    monkeypatch.setattr(frf_mod, "frf_signature_ok", lambda app, sig, modulus=None: sig == SIG)


def test_the_signature_check_matches_what_the_bootloader_verifies(synth_cflash: bytes) -> None:
    """The message the FBL hashes in CheckMemory, as the ODX signer builds it: a key of ours signs, the check
    agrees; one byte of the application changed and it refuses."""
    kp = generate_rsa1024_e3_keypair()
    n = bytes.fromhex(kp["n_hex"])
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    sig = sign_fbl_odx_application(app, n, int(kp["d_hex"], 16))
    assert _real_signature_check(app, sig, n)
    assert not _real_signature_check(app[:-1] + bytes([app[-1] ^ 1]), sig, n)
    assert not _real_signature_check(app, sig, STOCK_FBL_MODULUS)


def test_the_signature_is_checked_with_this_ecus_bootloader_key_before_anything_else(
        synth_cflash: bytes, tmp_path: Path, monkeypatch) -> None:
    """ContiTool can put its own key into the bootloader: the FRF is checked with the key the ECU holds (its latest
    read), with none on the engineering bootloader, and a refused one never opens the bus."""
    from contitool.can import workflows
    from contitool.storage import latest_area

    set_lang("en")
    monkeypatch.setattr(frf_mod, "frf_signature_ok", _real_signature_check)
    kp = generate_rsa1024_e3_keypair()
    own = bytes.fromhex(kp["n_hex"])
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    frf = read_frf(_frf(app, sig=sign_fbl_odx_application(app, own, int(kp["d_hex"], 16))))
    assert "own key" not in frf_mod.frf_signature_problem(frf)  # factory key: refused
    assert "own key" in frf_mod.frf_signature_problem(frf, fbl_modulus=STOCK_FBL_MODULUS[::-1])
    assert frf_mod.frf_signature_problem(frf, fbl_modulus=own) == ""
    assert frf_mod.frf_signature_problem(frf, fbl_open=True) == ""
    monkeypatch.setattr(workflows, "J533CanLink", lambda *a, **k: pytest.fail("the bus must stay closed"))
    with pytest.raises(RuntimeError, match="does not verify"):
        workflows.can_flash_frf("fake", frf, session_dir=tmp_path / "s")

    unit = tmp_path / "3Q0907530C_TST-SYN01.01.260000001"
    for d, size in (("base_read", 0x180000), ("2026-11-09_10-00-00_read", 0x180000),
                    ("2026-11-09_11-00-00_flashed", 0x180000), ("2026-11-09_12-00-00_read", 100)):
        (unit / "dumps" / d).mkdir(parents=True)
        (unit / "dumps" / d / "Cflash.bin").write_bytes(bytes(size))
    assert latest_area(unit, "Cflash.bin") == unit / "dumps" / "2026-11-09_11-00-00_flashed" / "Cflash.bin"
    assert latest_area(unit, "Uflash.bin") is None


def test_an_frf_decrypts_to_its_application_signature_and_idents(synth_cflash: bytes) -> None:
    set_lang("en")
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    frf = read_frf(_frf(app))
    assert (frf.part_number, frf.sw_version, frf.app, frf.signature) == ("3Q0907530AC", "5388", app, SIG)
    ecu = {"F187": "3Q0907530AA", "F189": "5301", "F191": "3Q0907530C", "F1A3": "521"}
    assert frf_ident_problems(frf, ecu) == ([], [])
    hard, soft = frf_ident_problems(frf, ecu | {"F191": "5Q0907530", "F189": "5366"})
    assert len(hard) == 1 and "5Q0907530" in hard[0] and len(soft) == 1 and "5366" in soft[0]
    broken = bytearray(app)
    broken[0x1000] ^= 0xFF
    with pytest.raises(ValueError, match="CRC-16"):
        read_frf(_frf(bytes(broken)))
    with pytest.raises(ValueError, match="Not an ODIS FRF"):
        read_frf(b"PK" + bytes(100))


def test_a_plain_odx_is_the_same_container_without_the_frf_wrapping(synth_cflash: bytes) -> None:
    """FL_..._S.odx as it lies inside the FRF: same application, signature and idents; the file picker tells the two
    apart by content, not by extension."""
    set_lang("en")
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    odx = _odx(app).encode()
    from_frf = read_frf(_frf(app))
    plain = read_odx(odx, "C:\\flash\\FL_3Q0907530AC_5388_S.odx")
    assert (plain.name, plain.kind, from_frf.kind) == ("FL_3Q0907530AC_5388_S", "ODX", "FRF")
    assert (plain.app, plain.signature, plain.idents, plain.part_number, plain.sw_version) == (
        from_frf.app, from_frf.signature, from_frf.idents, from_frf.part_number, from_frf.sw_version)
    assert read_flash_file(b"\xef\xbb\xbf\r\n" + odx, "x.odx").kind == "ODX"  # BOM and a blank line first
    assert read_flash_file(odx).name == "FL_3Q0907530AC_5388_S"  # no file name: taken from the ECU-MEM
    assert read_flash_file(_frf(app), "renamed.odx").kind == "FRF"  # content decides, not the extension
    broken = bytearray(app)
    broken[0x1000] ^= 0xFF
    with pytest.raises(ValueError, match="ODX application is damaged: CRC-16"):
        read_odx(_odx(bytes(broken)).encode())
    with pytest.raises(ValueError, match="Not an ODX file"):
        read_flash_file(b"<?xml version='1.0'?><ODX><unclosed>")
    with pytest.raises(ValueError, match="compressed or encrypted"):
        read_odx(_odx(app).replace("<ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>" + app.hex().upper()[:8],
                                   "<ENCRYPT-COMPRESS-METHOD>11</ENCRYPT-COMPRESS-METHOD><DATA>" + app.hex().upper()[:8]).encode())


def test_frf_flash_checks_the_ecu_then_programs_with_the_frf_signature(synth_cflash: bytes, tmp_path: Path, monkeypatch) -> None:
    from contitool.can import workflows

    set_lang("en")
    frf = read_frf(_frf(bytes(split_cflash_or_app(synth_cflash)[1])))
    ecu = {"F187": "3Q0907530AA", "F189": "5366", "F191": "3Q0907530C", "F1A3": "521"}
    programmed: list[bytes] = []
    monkeypatch.setattr(workflows, "J533CanLink", lambda *a, **k: contextlib.nullcontext())
    monkeypatch.setattr(workflows, "_read_ident_dids", lambda _link: dict(ecu))
    monkeypatch.setattr(workflows, "_probe_app_or_fbl", lambda *a, **k: ("5003", False))
    monkeypatch.setattr(workflows, "_program_application_uds",
                        lambda _l, app, signature_128b, **_k: programmed.append(signature_128b) or {})
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)

    with pytest.raises(RuntimeError, match="5366"):  # ODIS would not flash 5388 onto 5366: not without asking
        workflows.can_flash_frf("fake", frf, session_dir=tmp_path / "a")
    assert programmed == []
    res = workflows.can_flash_frf("fake", frf, session_dir=tmp_path / "b", allow_unlisted=True)
    assert programmed == [SIG] and res["complete"]
    ecu["F191"] = "5Q0907530"  # other hardware: refused even when told to go on
    with pytest.raises(RuntimeError, match="5Q0907530"):
        workflows.can_flash_frf("fake", frf, session_dir=tmp_path / "c", allow_unlisted=True)
    assert programmed == [SIG]


def test_frf_bom_size_limit_and_fd_0data_security_matching(synth_cflash: bytes, monkeypatch) -> None:
    set_lang("en")
    app = bytes(split_cflash_or_app(synth_cflash)[1])
    other_sig = bytes([0xAA] * 128)

    # 1. Enclosing <DATABLOCK>: picks FD_0DATA's signature, NOT the earlier FD_0ERASEDATA signature
    odx_db = (
        '<?xml version="1.0" encoding="UTF-8"?><ODX><FLASH><ECU-MEMS><ECU-MEM>'
        '<SHORT-NAME>EMEM_3Q0907530AC5388_S</SHORT-NAME><MEM>'
        '<SESSIONS><SESSION><DATABLOCKS>'
        '<DATABLOCK ID="DB_ERASE"><FLASHDATA-REF ID-REF="EMEM_X.FD_0ERASEDATA"/>'
        f'<SECURITYS><SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_S</SECURITY-METHOD><FW-SIGNATURE>{other_sig.hex()}</FW-SIGNATURE></SECURITY></SECURITYS>'
        '</DATABLOCK>'
        '<DATABLOCK ID="DB_APP"><FLASHDATA-REF ID-REF="EMEM_X.FD_0DATA"/>'
        f'<SECURITYS><SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_S</SECURITY-METHOD><FW-SIGNATURE>{SIG.hex()}</FW-SIGNATURE></SECURITY></SECURITYS>'
        '</DATABLOCK>'
        '</DATABLOCKS></SESSION></SESSIONS>'
        '<FLASHDATAS>'
        '<FLASHDATA ID="EMEM_X.FD_0ERASEDATA"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>01</DATA></FLASHDATA>'
        f'<FLASHDATA ID="EMEM_X.FD_0DATA"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{app.hex().upper()}</DATA></FLASHDATA>'
        '</FLASHDATAS></MEM></ECU-MEM></ECU-MEMS></FLASH></ODX>'
    )
    assert read_odx(odx_db.encode("utf-8")).signature == SIG

    # 2. <VALIDITY-FOR>: picks FD_0DATA's signature over earlier FD_0ERASEDATA signature
    odx_val = (
        '<?xml version="1.0" encoding="UTF-8"?><ODX><FLASH><ECU-MEMS><ECU-MEM>'
        '<SHORT-NAME>EMEM_3Q0907530AC5388_S</SHORT-NAME><MEM><FLASHDATAS>'
        f'<FLASHDATA ID="EMEM_X.FD_0DATA"><ENCRYPT-COMPRESS-METHOD>00</ENCRYPT-COMPRESS-METHOD><DATA>{app.hex().upper()}</DATA></FLASHDATA>'
        '</FLASHDATAS></MEM><SECURITYS>'
        f'<SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_S</SECURITY-METHOD><FW-SIGNATURE>{other_sig.hex()}</FW-SIGNATURE><VALIDITY-FOR>FD_0ERASEDATA</VALIDITY-FOR></SECURITY>'
        f'<SECURITY><SECURITY-METHOD>SIG_SHA1-RSA1024_S</SECURITY-METHOD><FW-SIGNATURE>{SIG.hex()}</FW-SIGNATURE><VALIDITY-FOR>FD_0DATA</VALIDITY-FOR></SECURITY>'
        '</SECURITYS></ECU-MEM></ECU-MEMS></FLASH></ODX>'
    )
    assert read_odx(odx_val.encode("utf-8")).signature == SIG

    # 3. BOM + leading whitespace inside FRF ZIP entry is stripped cleanly
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("FL_3Q0907530AC_5388_S.odx", b"\xef\xbb\xbf\r\n" + odx_db.encode("utf-8"))
    plain = buf.getvalue()
    frf_bytes = bytes(a ^ b for a, b in zip(plain, _keystream()))
    assert read_frf(frf_bytes).signature == SIG

    # 4. Decompressed ODX size cap enforced before zf.read()
    monkeypatch.setattr(frf_mod, "ODX_MAX_UNCOMPRESSED", 1024)
    with pytest.raises(ValueError, match="too large"):
        read_frf(frf_bytes)


def test_issue_241_can_flash_frf_handles_fbl_erase_failed_error(synth_cflash: bytes, tmp_path: Path, monkeypatch) -> None:
    """#241: FblEraseFailedError (71 01 FF 00 01) during can_flash_frf produces a clear bilingual RuntimeError."""
    from contitool.can import workflows

    frf = read_frf(_frf(bytes(split_cflash_or_app(synth_cflash)[1])))
    ecu = {"F187": "3Q0907530AA", "F189": "5388", "F191": "3Q0907530C", "F1A3": "521"}
    monkeypatch.setattr(workflows, "J533CanLink", lambda *a, **k: contextlib.nullcontext())
    monkeypatch.setattr(workflows, "_read_ident_dids", lambda _link: dict(ecu))
    monkeypatch.setattr(workflows, "_probe_app_or_fbl", lambda *a, **k: ("5002", True))

    def _raise_erase(*_a, **_k):
        raise workflows.FblEraseFailedError("RoutineControl EraseMemory (FF00) reported failure: 7101ff0001")

    monkeypatch.setattr(workflows, "_program_application_uds", _raise_erase)
    for lang, tok in (("ru", "отклонил команду стирания"), ("en", "rejected")):
        set_lang(lang)
        with pytest.raises(RuntimeError, match=tok):
            workflows.can_flash_frf("fake", frf, session_dir=tmp_path / f"erase_{lang}")


def test_issue_245_can_upload_zdc_datasets_reordered_013023_cflash_rows_and_shifted_dfoff(
    synth_cflash: bytes, synth_dflash: bytes, monkeypatch
) -> None:
    """#245: On SW 5304 (ODX 013023), reordered CFlash descriptor rows (e.g. BEM @ row 4, MAIN_GW @ row 6)
    map by dfoff (0x1340 -> idx 4), and shifted-dfoff same-length slots fall back to canonical export_zdc_block."""
    import struct

    from contitool.can import workflows
    from contitool.core.zdc import build_fpa_preset_block, export_zdc_block, parse_cflash_zdc_upload_map

    df = bytearray(synth_dflash)
    df[0x1340:0x2440] = build_fpa_preset_block("fwd", existing_zdc4=bytes(df[0x1340:0x2440])).to_sealed_bytes()
    df[0x2440:0x3040] = b"\xff" * (0x3040 - 0x2440)  # empty BEM slot on non-LIN car
    expected_fpa = export_zdc_block(bytes(df), 4)

    # 1. Reordered 013023 CFlash rows: BEM (0x2440, empty) sits at row 4, SSA at 0x1380, MAIN_GW (0x1340) at row 6
    rows_5304 = [
        (0x00000A00, 0x0080, 1, 0x0080, 0x0080),
        (0x00000A80, 0x0100, 1, 0x0100, 0x0100),
        (0x00001380, 0x0800, 1, 0x0200, 0x0800),
        (0x00001B80, 0x0400, 1, 0x0A00, 0x0400),
        (0x00000B80, 0x0800, 1, 0x2440, 0x0C00),  # row 4 = BEM (0x2440, all 0xFF!)
        (0x00003E00, 0x012E, 1, 0x1200, 0x0140),
        (0x00001F80, 0x1100, 1, 0x1340, 0x1100),  # row 6 = MAIN_GW (0x1340, 0x1100 B -> UDS 0x1F80)
    ]
    cf_5304 = bytearray(synth_cflash)
    tbl = b"".join(struct.pack("<IHHHH", *r) for r in rows_5304)
    cf_5304[0x01E500 : 0x01E500 + len(tbl)] = tbl
    fmap = parse_cflash_zdc_upload_map(bytes(cf_5304))
    assert fmap[4] == (0x00001F80, 0x1100, True, 0x1340, 0x1100)
    assert fmap[6] == (0x00000B80, 0x0800, True, 0x2440, 0x0C00)

    seen_uploads: list[tuple[int, int, bytes]] = []

    class _FakeUploadLink:
        def __init__(self) -> None:
            self._buf = bytearray()
            self._addr = 0
            self._size = 0

        def request_uds(self, req: bytes, expected_sid: int | None = None, **_kw) -> bytes:  # noqa: ARG002
            if req == b"\x10\x40":
                return b"\x50\x40\x00\x32\x01\xf4"
            if req[:2] == b"\x2e\xf1":
                return b"\x6e" + req[1:3]
            if req[0] == 0x34:
                self._addr = int.from_bytes(req[3:7], "big")
                self._size = int.from_bytes(req[7:11], "big")
                self._buf = bytearray()
                return b"\x74\x20\x00\xfc"
            if req[0] == 0x36:
                self._buf.extend(req[2:])
                return bytes([0x76, req[1]])
            if req == b"\x37":
                seen_uploads.append((self._addr, self._size, bytes(self._buf)))
                return b"\x77"
            if req[:4] == b"\x31\x01\x02\xef":
                return b"\x71\x01\x02\xef\xff\xff"
            if req == b"\x31\x03\x02\xef":
                return b"\x71\x03\x02\xef\x02\xff\xff"
            if req == b"\x22\x06\x00":
                return b"\x62\x06\x00" + bytes(30)
            if req[:3] == b"\x2e\x06\x00":
                return b"\x6e\x06\x00"
            if req == b"\x11\x02":
                return b"\x51\x02"
            return b"\x50\x03"

    monkeypatch.setattr(workflows, "J533CanLink", lambda *_a, **_k: contextlib.nullcontext(_FakeUploadLink()))
    monkeypatch.setattr(workflows, "_uds_session", lambda _l: contextlib.nullcontext())
    monkeypatch.setattr(workflows, "_uds_security_20103", lambda *_a, **_k: None)
    monkeypatch.setattr(workflows.time, "sleep", lambda _s: None)

    res = workflows.can_upload_zdc_datasets(
        "fake",
        bytes(df),
        blocks=[4],
        cflash_bytes=bytes(cf_5304),
        write_passport=False,
        reset_after=False,
    )
    assert res["complete"] is True
    assert seen_uploads == [(0x00001F80, 0x1100, expected_fpa)]


