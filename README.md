# CryptVault - Authenticated File Encryption & Decryption Toolkit

Author: **Aun Haider Niazi** - BS Information Engineering Technology, Foundation University Islamabad (FUSST)

CryptVault encrypts files with **AES-256-GCM**, derives keys with **PBKDF2-HMAC-SHA256**, and streams data in chunks so large files never load fully into memory. Tampering is detected on every chunk.

## Features
- Authenticated encryption (confidentiality + integrity)
- Chunked streaming, constant memory (default 1 MiB chunks)
- Header binding through AAD, so header edits are detected
- Chunk reordering, duplication and truncation detection
- Atomic writes: failed decryption never leaves partial output
- SHA-256 reporting for plaintext and ciphertext
- Optional multi-pass file shredding
- CLI (`encrypt`, `decrypt`, `inspect`) and dark-mode Streamlit UI
- Reads legacy v1 files

## Architecture

```
cryptvault.py   core library + CLI
app.py          Streamlit UI (encrypt, decrypt, inspect, tamper demo)
tests/          pytest suite (67 tests)
```

## Binary Format (v2)

Header: 37 bytes, big-endian.

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | Magic `CVLT` |
| 4 | 1 | Format version (`2`) |
| 5 | 4 | PBKDF2 iterations |
| 9 | 16 | Salt (CSPRNG, one per file) |
| 25 | 8 | Nonce prefix (CSPRNG, one per file) |
| 33 | 4 | Chunk size in bytes |

Body: a sequence of AES-GCM chunks. Each chunk is `ciphertext || 16-byte tag`. The final chunk is the only one that may be short.

**Per-chunk nonce:** `nonce_prefix (8 B) || chunk_index (4 B, big-endian)`

**Per-chunk AAD:** `header (37 B) || chunk_index (4 B) || final_flag (1 B)`

The AAD design means:
- Editing any header byte breaks every chunk's tag.
- Reordering or duplicating chunks breaks the index in the AAD.
- Truncating the file breaks the `final_flag` on the new last chunk.
- Appending data breaks the `final_flag` on the old last chunk.

## Key Derivation

PBKDF2-HMAC-SHA256 turns the passphrase into a 256-bit key.
- Default: 600,000 iterations (OWASP guidance)
- Decryption refuses fewer than 100,000 iterations, which blocks KDF downgrade attacks.
- Chunk size is capped at 64 MiB, so a tampered header cannot force a huge allocation.

## Threat Model

**Protected against**
- Reading the file without the passphrase (confidentiality)
- Modifying ciphertext, header, chunk order, or length (integrity and authenticity)
- Brute-forcing weak passphrases, slowed by PBKDF2 (partial mitigation)
- Leaving partial plaintext on disk after a failed decryption

**Not protected against**
- A weak passphrase. PBKDF2 slows guessing but cannot save a short or common passphrase.
- Malware or a compromised machine that can read the passphrase or the decrypted data
- Secure shredding on SSDs, journaling file systems and cloud-synced folders. Overwriting is best effort, and copies may survive.
- Side channels beyond what the `cryptography` library provides
- Key management: the scheme is passphrase-only, with no key escrow and no recovery if the passphrase is lost

## Setup

```bash
pip install -r requirements.txt
```

## CLI Usage

```bash
# Encrypt (prompts for passphrase if -p is omitted)
python cryptvault.py encrypt report.pdf --chunk-kib 1024

# Encrypt and securely delete the original
python cryptvault.py encrypt report.pdf --shred

# Inspect header without a passphrase
python cryptvault.py inspect report.pdf.cvlt

# Decrypt and verify
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

## Streamlit UI

```bash
streamlit run app.py
```

Tabs:
- **Encrypt:** choose iterations and chunk size, download the `.cvlt` file.
- **Decrypt:** verify and restore, shows the restored SHA-256.
- **Inspect header:** shows header fields and the layout.
- **Tamper demo:** encrypts a message, applies an attack (bit flip, header edit, truncation, reorder, append, wrong passphrase), and shows the rejection.

## Tests

```bash
pytest -v
```

The suite covers:
- round trips at chunk boundaries (0, 1, chunk-1, chunk, chunk+1 bytes)
- wrong passphrase and empty passphrase
- bit flips in every chunk, including tag bytes
- truncation, appended data, chunk reordering and duplication
- every header byte (except the iteration field, tested separately)
- hostile iteration and chunk-size values
- AAD binding, including a header swap
- atomic output: failed decryption creates no output
- shredding, CLI, legacy v1 files
- memory test: a 20 MiB file streams in under 4 MiB peak

## Author

Aun Haider Niazi - BS Information Engineering Technology, Foundation University Islamabad (FUSST)
