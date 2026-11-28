"""Unit and negative tests for CryptVault. Run: pytest -v   (Author: Aun Haider Niazi)"""
import getpass
import io
import math
import os
import struct
import sys
import tracemalloc
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import cryptvault as cv  # noqa: E402

PW = "correct horse battery staple"
IT = cv.MIN_ITERATIONS          # fastest allowed KDF setting, keeps the suite quick
CH = 1024
HS = cv.HEADER_SIZE
TAG = cv.TAG_LEN


def enc(data: bytes, chunk: int = CH) -> bytes:
    return cv.encrypt_bytes(data, PW, IT, chunk)[0]


def blocks(blob: bytes, chunk: int = CH):
    size = chunk + TAG
    body = blob[HS:]
    return [body[i:i + size] for i in range(0, len(body), size)]


def flip(blob: bytes, pos: int, mask: int = 0x01) -> bytes:
    b = bytearray(blob)
    b[pos] ^= mask
    return bytes(b)


SAMPLE = os.urandom(3 * CH + 17)    # 3 full chunks + 1 short final chunk


# ------------------------------------------------------------- round trips
@pytest.mark.parametrize("size", [0, 1, CH - 1, CH, CH + 1, 3 * CH + 17])
def test_roundtrip_sizes(size):
    data = os.urandom(size)
    blob, info = cv.encrypt_bytes(data, PW, IT, CH)
    chunks = max(1, math.ceil(size / CH))
    assert info["chunks"] == chunks
    assert len(blob) == HS + size + TAG * chunks
    plain, dinfo = cv.decrypt_bytes(blob, PW)
    assert plain == data
    assert dinfo["bytes_restored"] == size
    assert dinfo["restored_sha256"] == info["plaintext_sha256"]


def test_file_roundtrip_and_checksums(tmp_path):
    src = tmp_path / "doc.bin"
    src.write_bytes(os.urandom(5 * CH + 3))
    res = cv.encrypt_file(src, None, PW, IT, chunk_size=CH)
    assert res["output"].endswith("doc.bin.cvlt")
    assert res["ciphertext_sha256"] == cv.sha256_file(Path(res["output"]))
    out = tmp_path / "restored.bin"
    dres = cv.decrypt_file(Path(res["output"]), out, PW)
    assert out.read_bytes() == src.read_bytes()
    assert dres["restored_sha256"] == res["plaintext_sha256"]
    assert not list(tmp_path.glob("*.tmp"))


def test_default_decrypt_name_strips_cvlt(tmp_path):
    src = tmp_path / "a.txt"
    src.write_bytes(b"hello")
    cv.encrypt_file(src, None, PW, IT)
    src.unlink()
    res = cv.decrypt_file(tmp_path / "a.txt.cvlt", None, PW)
    assert Path(res["output"]).name == "a.txt"
    assert (tmp_path / "a.txt").read_bytes() == b"hello"


def test_fresh_salt_and_nonce_every_time():
    a, b = enc(b"same data"), enc(b"same data")
    assert a != b
    assert a[9:25] != b[9:25]      # salt
    assert a[25:33] != b[25:33]    # nonce prefix


def test_short_reads_are_handled():
    class Dribble:
        def __init__(self, data):
            self.buf = io.BytesIO(data)

        def read(self, n=-1):
            return self.buf.read(7 if n < 0 or n > 7 else n)

    out = io.BytesIO()
    cv.encrypt_stream(Dribble(SAMPLE), out, PW, IT, CH)
    res = io.BytesIO()
    cv.decrypt_stream(Dribble(out.getvalue()), res, PW)
    assert res.getvalue() == SAMPLE


# -------------------------------------------------------- wrong credentials
def test_wrong_passphrase_rejected():
    with pytest.raises(PermissionError, match="Authentication failed"):
        cv.decrypt_bytes(enc(SAMPLE), "wrong passphrase")


def test_empty_passphrase_rejected():
    with pytest.raises(ValueError):
        cv.encrypt_bytes(b"x", "", IT, CH)
    with pytest.raises(ValueError):
        cv.decrypt_bytes(enc(b"x"), "")


# ----------------------------------------------------------- ciphertext tamper
def test_bit_flip_in_every_chunk_is_detected():
    blob = enc(SAMPLE)
    n = len(blocks(blob))
    assert n == 4
    for i in range(n):
        start = HS + i * (CH + TAG)
        end = start + len(blocks(blob)[i])
        for pos in (start, (start + end) // 2, end - 1):     # first byte, middle, last byte of tag
            with pytest.raises(PermissionError):
                cv.decrypt_bytes(flip(blob, pos), PW)


def test_truncating_final_chunk_is_detected():
    blob = enc(SAMPLE)
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(blob[:HS + 3 * (CH + TAG)], PW)    # clean cut on a chunk boundary


def test_truncation_variants():
    blob = enc(SAMPLE)
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(blob[:-1], PW)
    with pytest.raises(ValueError):
        cv.decrypt_bytes(blob[:HS], PW)
    with pytest.raises(ValueError):
        cv.decrypt_bytes(blob[:HS + 5], PW)
    with pytest.raises(ValueError):
        cv.decrypt_bytes(b"", PW)


def test_appended_data_is_detected():
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(enc(SAMPLE) + b"\x00", PW)
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(enc(SAMPLE) + os.urandom(CH + TAG), PW)


def test_chunk_reordering_is_detected():
    blob = enc(SAMPLE)
    b = blocks(blob)
    swapped = blob[:HS] + b[1] + b[0] + b[2] + b[3]
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(swapped, PW)


def test_chunk_duplication_is_detected():
    blob = enc(SAMPLE)
    b = blocks(blob)
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(blob[:HS] + b[0] + b[0] + b[1] + b[2] + b[3], PW)


# ------------------------------------------------------- header / AAD tamper
@pytest.mark.parametrize("offset", [o for o in range(HS) if not 5 <= o < 9])
def test_any_header_byte_flip_is_rejected(offset):
    """Magic, version, salt, nonce prefix and chunk size are all covered by the AAD or parsing."""
    with pytest.raises((ValueError, PermissionError)):
        cv.decrypt_bytes(flip(enc(SAMPLE), offset), PW)


def test_iteration_field_tamper():
    blob = enc(SAMPLE)
    bumped = blob[:5] + struct.pack(">I", IT + 1) + blob[9:]    # valid but different KDF cost
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(bumped, PW)
    weak = blob[:5] + struct.pack(">I", 1000) + blob[9:]        # downgrade attack
    with pytest.raises(ValueError, match="weak KDF"):
        cv.decrypt_bytes(weak, PW)


def test_hostile_chunk_size_cannot_force_huge_allocation():
    blob = enc(b"x")
    evil = blob[:33] + struct.pack(">I", 0xFFFFFFFF) + blob[37:]
    with pytest.raises(ValueError, match="Chunk size"):
        cv.decrypt_bytes(evil, PW)


def test_header_chunk_size_is_authenticated_by_aad():
    """Single short chunk: framing, key and nonce stay identical, so only the AAD can catch this edit."""
    blob = enc(b"short message")
    patched = blob[:33] + struct.pack(">I", 2 * CH) + blob[37:]
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(patched, PW)


def test_aad_binds_header_to_chunks():
    """Swap the header of file A onto the ciphertext of file B (same passphrase)."""
    a, b = enc(SAMPLE), enc(SAMPLE)
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(a[:HS] + b[HS:], PW)


def test_unsupported_version_and_bad_magic():
    blob = enc(b"x")
    with pytest.raises(ValueError, match="Unsupported format version"):
        cv.decrypt_bytes(blob[:4] + b"\x09" + blob[5:], PW)
    with pytest.raises(ValueError, match="missing CVLT"):
        cv.decrypt_bytes(b"NOPE" + blob[4:], PW)


# ----------------------------------------------------- failure hygiene on disk
def test_failed_decrypt_leaves_no_output_and_keeps_existing_file(tmp_path):
    src = tmp_path / "f.bin"
    src.write_bytes(SAMPLE)
    res = cv.encrypt_file(src, None, PW, IT, chunk_size=CH)
    enc_path = Path(res["output"])
    enc_path.write_bytes(flip(enc_path.read_bytes(), len(enc_path.read_bytes()) - 1))  # corrupt LAST chunk
    out = tmp_path / "out.bin"
    out.write_bytes(b"KEEP")
    with pytest.raises(PermissionError):
        cv.decrypt_file(enc_path, out, PW)
    assert out.read_bytes() == b"KEEP"                 # earlier good chunks never reached the real file
    assert not list(tmp_path.glob("*.tmp"))


def test_failed_decrypt_creates_nothing(tmp_path):
    bad = tmp_path / "x.cvlt"
    bad.write_bytes(enc(SAMPLE))
    with pytest.raises(PermissionError):
        cv.decrypt_file(bad, tmp_path / "x.out", "definitely-not-the-passphrase")
    assert not (tmp_path / "x.out").exists()
    assert not list(tmp_path.glob("*.tmp"))


def test_path_and_parameter_validation(tmp_path):
    src = tmp_path / "a.bin"
    src.write_bytes(b"x")
    with pytest.raises(FileNotFoundError):
        cv.encrypt_file(tmp_path / "missing", None, PW, IT)
    with pytest.raises(FileNotFoundError):
        cv.decrypt_file(tmp_path / "missing.cvlt", None, PW)
    with pytest.raises(ValueError, match="differ"):
        cv.encrypt_file(src, src, PW, IT)
    with pytest.raises(ValueError, match="weak KDF"):
        cv.encrypt_bytes(b"x", PW, 1000, CH)
    with pytest.raises(ValueError, match="Chunk size"):
        cv.encrypt_bytes(b"x", PW, IT, 8)


# ---------------------------------------------------------- inspect / legacy
def test_inspect_header(tmp_path):
    p = tmp_path / "f.cvlt"
    blob = enc(SAMPLE)
    p.write_bytes(blob)
    meta = cv.inspect_header(p)
    assert meta["magic"] == "CVLT" and meta["version"] == 2
    assert meta["iterations"] == IT and meta["chunk_size"] == CH
    assert meta["ciphertext_bytes"] == len(blob) - HS
    assert meta["salt_hex"] == blob[9:25].hex()
    p.write_bytes(b"not a vault file at all, just text padding.")
    with pytest.raises(ValueError):
        cv.inspect_header(p)


def test_legacy_v1_files_still_decrypt():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    salt, nonce, data = os.urandom(16), os.urandom(12), b"legacy single-shot payload"
    header = cv.HEADER_V1.pack(cv.MAGIC, 1, IT, salt, nonce)
    blob = header + AESGCM(cv.derive_key(PW, salt, IT)).encrypt(nonce, data, header)
    assert cv.decrypt_bytes(blob, PW)[0] == data
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(flip(blob, len(blob) - 1), PW)
    with pytest.raises(PermissionError):
        cv.decrypt_bytes(flip(blob, 12), PW)          # legacy header is AAD-bound too
    assert cv.describe_header(blob[:HS], len(blob))["mode"].startswith("single-shot")


# --------------------------------------------------------------- shredding
def test_shred_overwrites_before_unlink(tmp_path, monkeypatch):
    p = tmp_path / "secret.bin"
    p.write_bytes(b"TOP SECRET " * 400)
    size = p.stat().st_size
    monkeypatch.setattr(Path, "unlink", lambda self, *a, **k: None)   # keep file so we can inspect it
    cv.secure_shred(p, passes=2, block=1024)
    assert p.stat().st_size == size
    assert p.read_bytes() == bytes(size)               # final pass is all zeros


def test_shred_uses_random_passes(tmp_path, monkeypatch):
    p = tmp_path / "s.bin"
    p.write_bytes(os.urandom(3000))
    asked = []
    real = cv.secrets.token_bytes
    monkeypatch.setattr(cv.secrets, "token_bytes", lambda n: asked.append(n) or real(n))
    cv.secure_shred(p, passes=3, block=1024)
    assert sum(asked) == 3 * 3000
    assert not p.exists()


def test_shred_missing_file_is_noop(tmp_path):
    cv.secure_shred(tmp_path / "nope.bin")


def test_shred_refuses_symlink(tmp_path):
    target = tmp_path / "target.bin"
    target.write_bytes(b"keep me")
    link = tmp_path / "link.bin"
    try:
        link.symlink_to(target)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlinks unavailable on this platform: {exc}")
    with pytest.raises(ValueError, match="symbolic link"):
        cv.secure_shred(link)
    assert target.read_bytes() == b"keep me"


def test_hostile_iteration_header_cannot_burn_cpu():
    blob = enc(b"x")
    evil = blob[:5] + struct.pack(">I", 0xFFFFFFFF) + blob[9:]
    with pytest.raises(ValueError, match="excessive KDF"):
        cv.decrypt_bytes(evil, PW)


def test_encrypt_with_shred_removes_source(tmp_path):
    src = tmp_path / "plain.txt"
    src.write_bytes(b"remove me after encrypting")
    res = cv.encrypt_file(src, None, PW, IT, shred_source=True)
    assert not src.exists()
    assert cv.decrypt_bytes(Path(res["output"]).read_bytes(), PW)[0] == b"remove me after encrypting"


# ------------------------------------------------------------------- CLI
def test_cli_roundtrip_and_failure(tmp_path, capsys, monkeypatch):
    answers = iter([PW, PW, PW, "bad"])
    monkeypatch.setattr(getpass, "getpass", lambda *a, **k: next(answers))
    src = tmp_path / "n.txt"
    src.write_bytes(b"cli data " * 500)
    enc_path = tmp_path / "n.cvlt"
    args = ["encrypt", str(src), "-o", str(enc_path), "--iterations", str(IT), "--chunk-kib", "1"]
    assert cv.main(args) == 0
    assert cv.main(["inspect", str(enc_path)]) == 0
    assert "chunk_size: 1024" in capsys.readouterr().out
    out = tmp_path / "n.out"
    assert cv.main(["decrypt", str(enc_path), "-o", str(out)]) == 0
    assert out.read_bytes() == src.read_bytes()
    assert cv.main(["decrypt", str(enc_path), "-o", str(tmp_path / "z")]) == 1
    assert "SECURITY ERROR" in capsys.readouterr().err


# ------------------------------------------------------- constant memory
def test_large_file_is_streamed_not_loaded(tmp_path):
    src = tmp_path / "big.bin"
    with src.open("wb") as fh:
        for _ in range(20):
            fh.write(os.urandom(1 << 20))              # 20 MiB
    tracemalloc.start()
    res = cv.encrypt_file(src, None, PW, IT, chunk_size=64 * 1024)
    cv.decrypt_file(Path(res["output"]), tmp_path / "big.out", PW)
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    assert (tmp_path / "big.out").read_bytes() == src.read_bytes()
    assert peak < 4 * 1024 * 1024, f"peak {peak / 1e6:.1f} MB suggests the file was loaded into memory"
