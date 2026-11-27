"""
CryptVault — Authenticated File Encryption & Decryption Toolkit
---------------------------------------------------------------
Author: Aun Haider Niazi
Program: BS Information Engineering Technology (FUSST)

Security Architecture:
- Authenticated Encryption: AES-256-GCM (confidentiality + integrity + tamper detection)
- Key Derivation: PBKDF2-HMAC-SHA256 (600,000 iterations, OWASP-recommended) with per-file 16-byte CSPRNG salt
- Nonce Hygiene: Fresh 96-bit (12-byte) CSPRNG nonce per encryption operation
- Header Binding (AAD): Magic bytes, format version, KDF parameters, salt, and nonce authenticated via GCM AAD
- Safe I/O & Hygiene: Atomic temp-file writes, optional secure multi-pass file shredding, SHA-256 integrity verification, and CLI + interactive dark-mode Streamlit UI
"""

import argparse
import getpass
import hashlib
import os
import secrets
import struct
import sys
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"CVLT"
VERSION = 1
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32
DEFAULT_ITERATIONS = 600_000
HEADER_FMT = ">4sBI16s12s"
HEADER_SIZE = struct.calcsize(HEADER_FMT)


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """Derives a 256-bit AES key from a user passphrase using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Passphrase cannot be empty.")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_LEN,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(password.encode("utf-8"))


def sha256_file(path: Path) -> str:
    """Computes SHA-256 digest of a file in 64 KB blocks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def secure_shred(path: Path, passes: int = 2) -> None:
    """Overwrites file contents with random bytes and zeros before unlinking."""
    if not path.is_file():
        return
    size = path.stat().st_size
    with path.open("r+b") as fh:
        for _ in range(passes):
            fh.seek(0)
            fh.write(secrets.token_bytes(size))
            fh.flush()
            os.fsync(fh.fileno())
        fh.seek(0)
        fh.write(b"\x00" * size)
        fh.flush()
        os.fsync(fh.fileno())
    path.unlink()


def encrypt_file(
    input_path: Path,
    output_path: Path | None,
    password: str,
    iterations: int = DEFAULT_ITERATIONS,
    shred_source: bool = False,
) -> dict:
    """Encrypts a file using AES-256-GCM with authenticated header metadata."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Input file not found: {input_path}")

    out_path = output_path or input_path.with_name(input_path.name + ".cvlt")
    salt = secrets.token_bytes(SALT_LEN)
    nonce = secrets.token_bytes(NONCE_LEN)
    key = derive_key(password, salt, iterations)

    header = struct.pack(HEADER_FMT, MAGIC, VERSION, iterations, salt, nonce)
    plaintext = input_path.read_bytes()
    orig_hash = hashlib.sha256(plaintext).hexdigest()

    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext, associated_data=header)

    tmp_path = out_path.with_name(out_path.name + ".tmp")
    tmp_path.write_bytes(header + ciphertext)
    tmp_path.replace(out_path)

    if shred_source:
        secure_shred(input_path)

    return {
        "input": str(input_path),
        "output": str(out_path),
        "plaintext_sha256": orig_hash,
        "ciphertext_sha256": sha256_file(out_path),
        "iterations": iterations,
    }


def decrypt_file(
    input_path: Path,
    output_path: Path | None,
    password: str,
) -> dict:
    """Authenticates header + ciphertext via AES-256-GCM and restores plaintext."""
    if not input_path.is_file():
        raise FileNotFoundError(f"Encrypted file not found: {input_path}")

    blob = input_path.read_bytes()
    if len(blob) < HEADER_SIZE + 16:
        raise ValueError("Corrupted or truncated ciphertext file.")

    header = blob[:HEADER_SIZE]
    ciphertext = blob[HEADER_SIZE:]
    magic, version, iterations, salt, nonce = struct.unpack(HEADER_FMT, header)

    if magic != MAGIC:
        raise ValueError("Invalid file format: missing CVLT header.")
    if version != VERSION:
        raise ValueError(f"Unsupported format version: {version}")
    if iterations < 100_000:
        raise ValueError("Refusing weak KDF iteration count (< 100,000).")

    key = derive_key(password, salt, iterations)
    aesgcm = AESGCM(key)

    try:
        plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=header)
    except InvalidTag as exc:
        raise PermissionError(
            "Authentication failed: wrong passphrase or ciphertext/header was tampered with."
        ) from exc

    if output_path is None:
        if input_path.suffix == ".cvlt":
            output_path = input_path.with_suffix("")
        else:
            output_path = input_path.with_name(input_path.name + ".decrypted")

    tmp_path = output_path.with_name(output_path.name + ".tmp")
    tmp_path.write_bytes(plaintext)
    tmp_path.replace(output_path)

    return {
        "input": str(input_path),
        "output": str(output_path),
        "restored_sha256": hashlib.sha256(plaintext).hexdigest(),
        "bytes_restored": len(plaintext),
    }


def inspect_header(input_path: Path) -> dict:
    """Reads unencrypted CryptVault header metadata without requiring the passphrase."""
    blob = input_path.read_bytes()
    if len(blob) < HEADER_SIZE:
        raise ValueError("File too small to contain a valid CVLT header.")
    magic, version, iterations, salt, nonce = struct.unpack(HEADER_FMT, blob[:HEADER_SIZE])
    if magic != MAGIC:
        raise ValueError("Not a CryptVault (.cvlt) file.")
    return {
        "magic": magic.decode("ascii"),
        "version": version,
        "kdf": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_hex": salt.hex(),
        "nonce_hex": nonce.hex(),
        "ciphertext_bytes": len(blob) - HEADER_SIZE,
    }


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cryptvault",
        description="CryptVault — Authenticated AES-256-GCM File Encryption Toolkit (Aun Haider Niazi)",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encrypt", help="Encrypt a file with AES-256-GCM")
    enc.add_argument("input", type=Path, help="Path to plaintext file")
    enc.add_argument("-o", "--output", type=Path, default=None, help="Output .cvlt path")
    enc.add_argument("-p", "--password", type=str, default=None, help="Passphrase (prompts securely if omitted)")
    enc.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help="PBKDF2 iterations (default: 600000)")
    enc.add_argument("--shred", action="store_true", help="Securely overwrite & delete original file after encryption")

    dec = sub.add_parser("decrypt", help="Decrypt and verify a .cvlt file")
    dec.add_argument("input", type=Path, help="Path to .cvlt encrypted file")
    dec.add_argument("-o", "--output", type=Path, default=None, help="Restored plaintext path")
    dec.add_argument("-p", "--password", type=str, default=None, help="Passphrase (prompts securely if omitted)")

    ins = sub.add_parser("inspect", help="Inspect cryptographic header metadata of a .cvlt file")
    ins.add_argument("input", type=Path, help="Path to .cvlt file")

    return parser


def main() -> int:
    parser = build_cli()
    args = parser.parse_args()

    try:
        if args.command == "inspect":
            meta = inspect_header(args.input)
            for k, v in meta.items():
                print(f"{k}: {v}")
            return 0

        password = args.password or getpass.getpass("Passphrase: ")
        if args.command == "encrypt":
            if not args.password:
                confirm = getpass.getpass("Confirm passphrase: ")
                if password != confirm:
                    print("Error: Passphrases do not match.", file=sys.stderr)
                    return 1
            res = encrypt_file(args.input, args.output, password, args.iterations, args.shred)
            print(f"[ENCRYPTED] {res['input']} -> {res['output']}")
            print(f"Plaintext SHA-256 : {res['plaintext_sha256']}")
            print(f"Ciphertext SHA-256: {res['ciphertext_sha256']}")
        elif args.command == "decrypt":
            res = decrypt_file(args.input, args.output, password)
            print(f"[VERIFIED & DECRYPTED] {res['input']} -> {res['output']}")
            print(f"Restored SHA-256  : {res['restored_sha256']}")
        return 0
    except Exception as exc:
        print(f"[SECURITY ERROR] {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
