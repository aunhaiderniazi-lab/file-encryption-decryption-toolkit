"""
CryptVault - Authenticated File Encryption & Decryption Toolkit
---------------------------------------------------------------
Author: Aun Haider Niazi
Program: BS Information Engineering Technology (FUSST)

Security architecture:
- Cipher: AES-256-GCM (confidentiality + integrity), applied per chunk (STREAM-style)
  so files of any size are processed in constant memory.
- KDF: PBKDF2-HMAC-SHA256, 600,000 iterations by default, fresh 16-byte CSPRNG salt per file.
- Nonce: 8-byte random per-file prefix + 32-bit big-endian chunk counter (12 bytes total).
- AAD: every chunk authenticates header || chunk index || final-chunk flag.
  This binds the header, blocks chunk reordering, and detects truncation.
- I/O hygiene: atomic temp-file writes with fsync, no plaintext left behind on failed
  decryption, SHA-256 reporting, optional multi-pass shredding of the source file.
- Format v1 (single-shot GCM) files can still be decrypted.
"""

import argparse
import getpass
import hashlib
import io
import os
import secrets
import struct
import sys
import tempfile
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"CVLT"
VERSION = 2            # current format: chunked AES-256-GCM
LEGACY_VERSION = 1     # original single-shot AES-256-GCM (decrypt only)
SALT_LEN = 16
NONCE_PREFIX_LEN = 8
TAG_LEN = 16
KEY_LEN = 32
DEFAULT_ITERATIONS = 600_000
MIN_ITERATIONS = 100_000
MAX_ITERATIONS = 10_000_000   # cap untrusted headers: no unbounded PBKDF2 work
MIN_PASSPHRASE_LEN = 8          # policy: refuse trivially weak passphrases
DEFAULT_CHUNK = 1 << 20        # 1 MiB
MIN_CHUNK = 64
MAX_CHUNK = 64 << 20           # 64 MiB, caps memory a tampered header can request
HEADER_V1 = struct.Struct(">4sBI16s12s")   # magic, version, iterations, salt, nonce
HEADER_V2 = struct.Struct(">4sBI16s8sI")   # magic, version, iterations, salt, nonce prefix, chunk size
HEADER_SIZE = HEADER_V2.size               # 37 bytes
assert HEADER_V1.size == HEADER_V2.size == 37


# ---------------------------------------------------------------- primitives
def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derives a 256-bit AES key from a passphrase using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Passphrase cannot be empty.")
    if len(password) < MIN_PASSPHRASE_LEN:
        raise ValueError(f"Passphrase must be at least {MIN_PASSPHRASE_LEN} characters long.")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=KEY_LEN, salt=salt, iterations=iterations)
    return kdf.derive(password.encode("utf-8"))


def sha256_file(path: Path) -> str:
    """SHA-256 of a file, read in 64 KB blocks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def secure_shred(path: Path, passes: int = 2, block: int = 1 << 20) -> None:
    """Overwrites a file (random passes, then zeros) in blocks, then unlinks it.
    Best effort only: SSD wear levelling and journaling file systems may keep copies.
    Refuses symlinks so shredding can never destroy a link's target."""
    if path.is_symlink():
        raise ValueError("Refusing to shred a symbolic link.")
    if not path.is_file():
        return
    size = path.stat().st_size

    def one_pass(fh, make_bytes):
        fh.seek(0)
        left = size
        while left:
            n = min(block, left)
            fh.write(make_bytes(n))
            left -= n
        fh.flush()
        os.fsync(fh.fileno())

    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "r+b") as fh:
        for _ in range(passes):
            one_pass(fh, secrets.token_bytes)
        one_pass(fh, bytes)
    path.unlink()


def _read_exact(fh, n: int) -> bytes:
    """Reads up to n bytes, looping over short reads; returns fewer only at EOF."""
    buf = bytearray()
    while len(buf) < n:
        part = fh.read(n - len(buf))
        if not part:
            break
        buf += part
    return bytes(buf)


def _nonce(prefix: bytes, index: int) -> bytes:
    return prefix + struct.pack(">I", index)


def _aad(header: bytes, index: int, final: bool) -> bytes:
    return header + struct.pack(">IB", index, int(final))


def _check_params(iterations: int, chunk_size=None) -> None:
    if iterations < MIN_ITERATIONS:
        raise ValueError(f"Refusing weak KDF iteration count (< {MIN_ITERATIONS:,}).")
    if iterations > MAX_ITERATIONS:
        raise ValueError(f"Refusing excessive KDF iteration count (> {MAX_ITERATIONS:,}).")
    if chunk_size is not None and not MIN_CHUNK <= chunk_size <= MAX_CHUNK:
        raise ValueError(f"Chunk size must be between {MIN_CHUNK} and {MAX_CHUNK} bytes.")


# ------------------------------------------------------------------- header
def parse_header(header: bytes) -> dict:
    """Parses and validates the fixed 37-byte header (no passphrase needed)."""
    if len(header) < HEADER_SIZE:
        raise ValueError("File too small to contain a valid CVLT header.")
    header = header[:HEADER_SIZE]
    if header[:4] != MAGIC:
        raise ValueError("Invalid file format: missing CVLT header.")
    version = header[4]
    if version == LEGACY_VERSION:
        _, _, iterations, salt, nonce = HEADER_V1.unpack(header)
        chunk_size = None
    elif version == VERSION:
        _, _, iterations, salt, nonce, chunk_size = HEADER_V2.unpack(header)
    else:
        raise ValueError(f"Unsupported format version: {version}")
    return {"raw": header, "version": version, "iterations": iterations,
            "salt": salt, "nonce": nonce, "chunk_size": chunk_size}


def describe_header(header: bytes, total_size: int) -> dict:
    """Human-readable header metadata for the CLI and the UI."""
    h = parse_header(header)
    info = {
        "magic": MAGIC.decode("ascii"),
        "version": h["version"],
        "mode": "chunked AES-256-GCM" if h["version"] == VERSION else "single-shot AES-256-GCM (legacy)",
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": h["iterations"],
        "salt_hex": h["salt"].hex(),
        "nonce_hex": h["nonce"].hex(),
    }
    if h["chunk_size"] is not None:
        info["chunk_size"] = h["chunk_size"]
    info["ciphertext_bytes"] = total_size - HEADER_SIZE
    return info


def inspect_header(input_path: Path) -> dict:
    """Reads only the header of a .cvlt file (never the whole file)."""
    with input_path.open("rb") as fh:
        header = _read_exact(fh, HEADER_SIZE)
    return describe_header(header, input_path.stat().st_size)


# ------------------------------------------------------------ stream engine
def encrypt_stream(fin, fout, password: str, iterations: int = DEFAULT_ITERATIONS,
                   chunk_size: int = DEFAULT_CHUNK) -> dict:
    """Encrypts a binary stream chunk by chunk. Memory use is O(chunk_size)."""
    _check_params(iterations, chunk_size)
    salt = secrets.token_bytes(SALT_LEN)
    prefix = secrets.token_bytes(NONCE_PREFIX_LEN)
    aead = AESGCM(derive_key(password, salt, iterations))
    header = HEADER_V2.pack(MAGIC, VERSION, iterations, salt, prefix, chunk_size)
    fout.write(header)

    digest, total, index = hashlib.sha256(), 0, 0
    cur = _read_exact(fin, chunk_size)
    while True:
        # look ahead one chunk so we know whether this one is the final chunk
        nxt = _read_exact(fin, chunk_size) if len(cur) == chunk_size else b""
        final = not nxt
        fout.write(aead.encrypt(_nonce(prefix, index), cur, _aad(header, index, final)))
        digest.update(cur)
        total += len(cur)
        if final:
            break
        if index >= 0xFFFFFFFF:
            raise OverflowError("Chunk counter exhausted; use a larger chunk size.")
        cur, index = nxt, index + 1
    return {"plaintext_sha256": digest.hexdigest(), "bytes_encrypted": total,
            "chunks": index + 1, "iterations": iterations, "chunk_size": chunk_size}


def decrypt_stream(fin, fout, password: str) -> dict:
    """Authenticates and decrypts a CryptVault stream (v2 chunked or v1 legacy).
    Raises PermissionError on any authentication failure. The caller must discard
    whatever was already written to fout if this raises."""
    h = parse_header(_read_exact(fin, HEADER_SIZE))
    _check_params(h["iterations"], h["chunk_size"])
    header = h["raw"]
    aead = AESGCM(derive_key(password, h["salt"], h["iterations"]))
    digest, total = hashlib.sha256(), 0

    try:
        if h["version"] == LEGACY_VERSION:
            body = fin.read()
            if len(body) < TAG_LEN:
                raise ValueError("Corrupted or truncated ciphertext file.")
            plain = aead.decrypt(h["nonce"], body, header)
            fout.write(plain)
            digest.update(plain)
            total = len(plain)
        else:
            size = h["chunk_size"] + TAG_LEN
            cur = _read_exact(fin, size)
            if len(cur) < TAG_LEN:
                raise ValueError("Corrupted or truncated ciphertext file.")
            index = 0
            while True:
                nxt = _read_exact(fin, size) if len(cur) == size else b""
                final = not nxt
                plain = aead.decrypt(_nonce(h["nonce"], index), cur, _aad(header, index, final))
                fout.write(plain)
                digest.update(plain)
                total += len(plain)
                if final:
                    break
                cur, index = nxt, index + 1
    except InvalidTag as exc:
        raise PermissionError(
            "Authentication failed: wrong passphrase, or the file/header was tampered with."
        ) from exc
    return {"restored_sha256": digest.hexdigest(), "bytes_restored": total}


def encrypt_bytes(data: bytes, password: str, iterations: int = DEFAULT_ITERATIONS,
                  chunk_size: int = DEFAULT_CHUNK):
    out = io.BytesIO()
    info = encrypt_stream(io.BytesIO(data), out, password, iterations, chunk_size)
    return out.getvalue(), info


def decrypt_bytes(blob: bytes, password: str):
    out = io.BytesIO()
    info = decrypt_stream(io.BytesIO(blob), out, password)
    return out.getvalue(), info


# --------------------------------------------------------------- file level
def _atomic_write(out_path: Path, writer) -> None:
    """Writes to a unique temp file in the destination directory, fsyncs,
    then atomically renames. A pre-planted <name>.tmp can no longer be followed."""
    fd, tmp_name = tempfile.mkstemp(prefix=out_path.name + ".", suffix=".tmp", dir=str(out_path.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            writer(fh)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, out_path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


def encrypt_file(input_path: Path, output_path, password: str,
                 iterations: int = DEFAULT_ITERATIONS, shred_source: bool = False,
                 chunk_size: int = DEFAULT_CHUNK) -> dict:
    """Encrypts a file with chunked AES-256-GCM (constant memory)."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")
    out_path = output_path or input_path.with_name(input_path.name + ".cvlt")
    if out_path.resolve() == input_path.resolve():
        raise ValueError("Output path must differ from input path.")

    result = {}

    def write(fh):
        with input_path.open("rb") as fin:
            result.update(encrypt_stream(fin, fh, password, iterations, chunk_size))

    _atomic_write(out_path, write)
    if shred_source:
        secure_shred(input_path)
    return {"input": str(input_path), "output": str(out_path),
            "ciphertext_sha256": sha256_file(out_path), **result}


def decrypt_file(input_path: Path, output_path, password: str) -> dict:
    """Authenticates and decrypts a .cvlt file (constant memory for v2 files)."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {input_path}")
    if output_path is None:
        output_path = (input_path.with_suffix("") if input_path.suffix == ".cvlt"
                       else input_path.with_name(input_path.name + ".decrypted"))
    if output_path.resolve() == input_path.resolve():
        raise ValueError("Output path must differ from input path.")

    result = {}

    def write(fh):
        with input_path.open("rb") as fin:
            result.update(decrypt_stream(fin, fh, password))

    _atomic_write(output_path, write)
    return {"input": str(input_path), "output": str(output_path), **result}


# --------------------------------------------------------------------- CLI
def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptvault",
        description="CryptVault - Authenticated AES-256-GCM File Encryption Toolkit (Aun Haider Niazi)")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="Encrypt a file with chunked AES-256-GCM")
    enc.add_argument("input", type=Path, help="Path to plaintext file")
    enc.add_argument("-o", "--output", type=Path, default=None, help="Output .cvlt path")
    enc.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS,
                     help=f"PBKDF2 iterations (default: {DEFAULT_ITERATIONS})")
    enc.add_argument("--chunk-kib", type=int, default=DEFAULT_CHUNK // 1024,
                     help="Chunk size in KiB (default: 1024)")
    enc.add_argument("--shred", action="store_true",
                     help="Securely overwrite & delete the original file after encryption")

    dec = sub.add_parser("decrypt", help="Decrypt and verify a .cvlt file")
    dec.add_argument("input", type=Path, help="Path to .cvlt encrypted file")
    dec.add_argument("-o", "--output", type=Path, default=None, help="Restored plaintext path")

    ins = sub.add_parser("inspect", help="Inspect the header of a .cvlt file")
    ins.add_argument("input", type=Path, help="Path to .cvlt file")
    return parser


def main(argv=None) -> int:
    args = build_cli().parse_args(argv)
    try:
        if args.command == "inspect":
            for k, v in inspect_header(args.input).items():
                print(f"{k}: {v}")
            return 0

        password = getpass.getpass("Passphrase: ")
        if args.command == "encrypt":
            if password != getpass.getpass("Confirm passphrase: "):
                print("Error: Passphrases do not match.", file=sys.stderr)
                return 1
            res = encrypt_file(args.input, args.output, password, args.iterations,
                               args.shred, args.chunk_kib * 1024)
            print(f"[ENCRYPTED] {res['input']} -> {res['output']}")
            print(f"Chunks            : {res['chunks']} x {res['chunk_size']} bytes")
            print(f"Plaintext SHA-256 : {res['plaintext_sha256']}")
            print(f"Ciphertext SHA-256: {res['ciphertext_sha256']}")
        else:
            res = decrypt_file(args.input, args.output, password)
            print(f"[VERIFIED & DECRYPTED] {res['input']} -> {res['output']}")
            print(f"Restored SHA-256  : {res['restored_sha256']}")
        return 0
    except Exception as exc:
        print(f"[SECURITY ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
