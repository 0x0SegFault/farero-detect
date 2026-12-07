# SPDX-License-Identifier: EUPL-1.2
"""verify_attestation.py on chains made here: a test root, an intermediate and a key with a
hand-built attestation record. No phone data."""
import datetime as dt
import importlib.util
import json
import pathlib

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

REPO = pathlib.Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("verify_attestation", REPO / "scripts" / "verify_attestation.py")
va = importlib.util.module_from_spec(spec)
spec.loader.exec_module(va)


# --- DER builder --------------------------------------------------------------------------

def _len(n):
    return bytes([n]) if n < 0x80 else (bytes([0x81, n]) if n < 0x100 else bytes([0x82, n >> 8, n & 0xFF]))


def tlv(tag: bytes, v: bytes) -> bytes:
    return tag + _len(len(v)) + v


def seq(*c): return tlv(b"\x30", b"".join(c))
def set_(*c): return tlv(b"\x31", b"".join(c))
def integer(v): return tlv(b"\x02", v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big", signed=True))
def enum(v): return tlv(b"\x0a", v.to_bytes(1, "big"))
def octets(v): return tlv(b"\x04", v)
def boolean(v): return tlv(b"\x01", b"\xff" if v else b"\x00")


def explicit(n, inner):
    if n < 31:
        return tlv(bytes([0xA0 | n]), inner)
    parts = [n & 0x7F]
    n >>= 7
    while n:
        parts.insert(0, (n & 0x7F) | 0x80)
        n >>= 7
    return tlv(bytes([0xBF] + parts), inner)


def key_description(challenge=b"7KQ2-93LD", boot=0, locked=True, level=1):
    app_id = seq(set_(seq(octets(b"io.github.x0x0segfault.farero"), integer(11))), set_(octets(b"\x07" * 32)))
    sw = seq(explicit(709, octets(app_id)))
    hw = seq(explicit(1, set_(integer(2))),
             explicit(704, seq(octets(b"\x01" * 32), boolean(locked), enum(boot), octets(b"\x02" * 32))),
             explicit(705, integer(150000)), explicit(706, integer(202508)),
             explicit(718, integer(20250805)), explicit(719, integer(20250805)))
    return seq(integer(300), enum(level), integer(300), enum(level), octets(challenge), octets(b""), sw, hw)


# --- Chains -------------------------------------------------------------------------------

def _cert(subject, key, issuer, issuer_key, serial, ext=None, ca=False):
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    b = (x509.CertificateBuilder()
         .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
         .public_key(key.public_key()).serial_number(serial)
         .not_valid_before(now).not_valid_after(now + dt.timedelta(days=3650))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if ext is not None:
        b = b.add_extension(x509.UnrecognizedExtension(x509.ObjectIdentifier(va.OID), ext), critical=False)
    return b.sign(issuer_key, hashes.SHA256())


@pytest.fixture(scope="module")
def keys():
    return [ec.generate_private_key(ec.SECP256R1()) for _ in range(4)]


def chain(keys, record=None, leaf_signer=None):
    root_k, mid_k, leaf_k, other_k = keys
    root = _cert("Test Root", root_k, "Test Root", root_k, 1, ca=True)
    mid = _cert("Test Mid", mid_k, "Test Root", root_k, 0x2C, ca=True)
    leaf = _cert("Android Keystore Key", leaf_k, "Test Mid", leaf_signer or mid_k, 3,
                 ext=record if record is not None else key_description())
    return [leaf, mid, root]


def roots_of(certs):
    return {va._spki(certs[-1])}


def test_a_good_chain_passes(keys):
    c = chain(keys)
    r = va.verify(c, roots_of(c), {"entries": {}}, b"7KQ2-93LD")
    assert r["ok"], r["problems"]
    rec = r["record"]
    assert rec["boot_state"] == "verified" and rec["locked"] is True
    assert rec["os_patch_text"] == "2025-08" and rec["packages"] == ["io.github.x0x0segfault.farero"]


def test_unverified_boot_and_unlocked_fail(keys):
    c = chain(keys, key_description(boot=2, locked=False))
    r = va.verify(c, roots_of(c), None, None)
    assert not r["ok"]
    assert r["checks"]["boot_verified"] is False and r["checks"]["locked"] is False


def test_a_software_record_proves_nothing(keys):
    c = chain(keys, key_description(level=0))
    assert va.verify(c, roots_of(c), None, None)["checks"]["hardware"] is False


def test_wrong_challenge_fails(keys):
    c = chain(keys)
    assert va.verify(c, roots_of(c), None, b"OTHER")["checks"]["challenge"] is False


def test_unknown_root_fails(keys):
    c = chain(keys)
    r = va.verify(c, set(), None, None)
    assert r["checks"]["google_root"] is False and not r["ok"]


def test_revoked_certificate_fails(keys):
    c = chain(keys)
    r = va.verify(c, roots_of(c), {"entries": {"2c": {"status": "REVOKED", "reason": "KEY_COMPROMISE"}}}, None)
    assert r["checks"]["not_revoked"] is False


def test_a_key_not_signed_by_the_next_certificate_fails(keys):
    c = chain(keys, leaf_signer=keys[3])
    assert va.verify(c, roots_of(c), None, None)["checks"]["signatures"] is False


def test_broken_record_is_a_problem_not_a_crash(keys):
    c = chain(keys, record=b"\x30\x05\x02\x01")
    r = va.verify(c, roots_of(c), None, None)
    assert not r.get("ok") and "record" not in r


def test_cli_reads_a_pem_file(keys, tmp_path, capsys, monkeypatch):
    c = chain(keys)
    pem = tmp_path / "farero-attestation.pem"
    pem.write_bytes(b"".join(x.public_bytes(serialization.Encoding.PEM) for x in c))
    roots = tmp_path / "roots.json"
    roots.write_text(json.dumps({"roots": [c[-1].public_bytes(serialization.Encoding.PEM).decode()]}))
    monkeypatch.setattr("sys.argv", ["v", str(pem), "--roots", str(roots), "--offline", "--challenge", "7KQ2-93LD"])
    assert va.main() == 0
    assert "All checks pass." in capsys.readouterr().out


def test_the_google_roots_file_parses():
    assert len(va.load_roots(va.ROOTS)) >= 2


def test_a_real_emulator_chain(capsys, monkeypatch):
    """Made by Farero 0.2.9 on the Android 15 emulator (software keystore), code 7KQ2-93LD."""
    pem = REPO / "tests" / "fixtures" / "attestation" / "emulator-software.pem"
    chain = x509.load_pem_x509_certificates(pem.read_bytes())
    r = va.verify(chain, va.load_roots(va.ROOTS), None, b"7KQ2-93LD")
    c = r["checks"]
    assert c["signatures"] and c["challenge"]
    assert not c["google_root"] and not c["hardware"] and not r["ok"]
    assert r["record"]["packages"] == ["io.github.x0x0segfault.farero"]
