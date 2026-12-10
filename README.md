# CryptVault

**File encryption + decryption toolkit** - command-line tool + Streamlit web page for encrypting files with a passphrase.

**CryptVault** uses **AES-256-GCM** for confidentiality + integrity. Contents can't be read or changed without the passphrase; any change to protected bytes, including ciphertext, header, ordering, truncation or appended data, makes decryption fail.

**Repo:** `aunhaiderniazi-lab/file-encryption-decryption-toolkit`
**Author:** Aun Haider Niazi, BS Information Engineering Technology, Foundation University Islamabad (FUSST)

---

## What it does

- Encrypt any file to `.cvlt`.
- Decrypt + verify; no partial output on failure.
- Stream in **1 MiB chunks**; constant memory; large files don't need to fit in RAM.
- Protect **each chunk** with AES-256-GCM.
- Protect **header + chunk index + final-chunk flag**; editing header, reordering, duplication, removal or insertion is rejected.
- **PBKDF2-HMAC-SHA256** key derivation; **600,000 iterations default**.
- Fresh **16-byte salt** + **8-byte random nonce prefix** per file; 32-bit big-endian chunk counter; 16-byte GCM tags.
- **Atomic output**; temporary files removed; **existing output preserved** on failed decryption.
- **SHA-256** checksums printed/reported for plaintext + ciphertext + restored data.
- **Inspect header** without a passphrase.
- **CLI** + **Streamlit** web page.
- **Tamper lab**; encrypt/decrypt; header inspection; **Flip one bit**, **Drop last chunk**, **Swap first two chunks**, **Duplicate first chunk**, **Append bytes**, **Lower KDF iteration count**, **Wrong passphrase**; no-tampering control.
- Optional `--shred` / shred source: best-effort overwrite + unlink source after successful encryption; refuses symlinks.
- **Legacy format v1** single-shot GCM can still decrypt.
- **Format v2** current chunked AES-256-GCM; `CVLT` magic; 37-byte header.
- One-way safety: there is **no recovery** if you lose the passphrase.
- Passphrase minimum **8 characters**; **12+** recommended; use a strong, unique passphrase or random phrase.
- `.gitignore`/repo setup ready for scratch runtime; verification used temporary files only.

### Limits

- A weak passphrase is still easy to guess; PBKDF2 slows guessing but can't fix a short passphrase.
- **Secure deletion is best effort.** SSDs, snapshots, backups, synced folders and journaling filesystems may retain old copies.
- **No recovery.** Lost passphrase = lost data.
- **No claim of production readiness.** The repo itself says **no security review**.
- CLI `getpass` reads interactive terminal input; on Windows, piped `getpass` is not a reliable test; use an interactive terminal.
- Keep passphrases out of command-line arguments, logs, commits, shell history.

---

## Requirements

- Python
- `pip install -r requirements.txt`

**Libraries:** `cryptography`, `streamlit`, `pandas`, `pytest`.
**Verification used:** Python 3.13; full test suite; CLI; Streamlit in real browser + `AppTest`.

---

## Build + run

### Clone + setup

```bash
git clone https://github.com/aunhaiderniazi-lab/file-encryption-decryption-toolkit.git
cd file-encryption-decryption-toolkit
pip install -r requirements.txt
```

```powershell
git clone https://github.com/aunhaiderniazi-lab/file-encryption-decryption-toolkit.git
Set-Location .\file-encryption-decryption-toolkit
pip install -r requirements.txt
```

```bat
git clone https://github.com/aunhaiderniazi-lab/file-encryption-decryption-toolkit.git
cd file-encryption-decryption-toolkit
pip install -r requirements.txt
```

---

## Command-line tool

### Basic encrypt / inspect / decrypt

```bash
python cryptvault.py encrypt report.pdf
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

```powershell
python cryptvault.py encrypt report.pdf
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

```bat
python cryptvault.py encrypt report.pdf
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

### Full CLI example

```bash
python cryptvault.py encrypt report.pdf -o report.pdf.cvlt --iterations 600000 --chunk-kib 1024
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

```powershell
python cryptvault.py encrypt report.pdf -o report.pdf.cvlt --iterations 600000 --chunk-kib 1024
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

```bat
python cryptvault.py encrypt report.pdf -o report.pdf.cvlt --iterations 600000 --chunk-kib 1024
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

### CLI options

```text
python cryptvault.py encrypt INPUT [-o OUTPUT.cvlt]
                      [--iterations N] [--chunk-kib KIB] [--shred]

python cryptvault.py decrypt INPUT.cvlt [-o OUTPUT]
python cryptvault.py inspect INPUT.cvlt
```

- `encrypt INPUT` - encrypt any file.
- `-o`, `--output` - output `.cvlt` / restored output path. Defaults: `INPUT.cvlt`; decrypt `INPUT` without `.cvlt`, or `INPUT.decrypted`.
- `--iterations` - PBKDF2 rounds; default `600000`; bounded `100000`..`10000000`.
- `--chunk-kib` - integer chunk size in KiB; default `1024`; accepted `1`..`65536` KiB, producing `1024`..`64 MiB` byte chunks.
- `--shred` - securely overwrite + remove source after successful encryption; **best effort**.
- `decrypt` - verify + restore; wrong passphrase / tamper / truncation / append / reorder / duplicate rejected.
- `inspect` - print clear header metadata; no passphrase.

**Encryption prompts:** `Passphrase`, `Confirm passphrase`.
**Decryption prompts:** `Passphrase`.
**Never put the real passphrase in a shell command.**

### Windows PowerShell + cmd run

```powershell
# PowerShell
Set-Location .\file-encryption-decryption-toolkit
python cryptvault.py encrypt report.pdf -o report.pdf.cvlt
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

```bat
REM cmd
cd file-encryption-decryption-toolkit
python cryptvault.py encrypt report.pdf -o report.pdf.cvlt
python cryptvault.py inspect report.pdf.cvlt
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
```

---

## Web page - Streamlit

```bash
streamlit run app.py
```

```powershell
streamlit run app.py
```

```bat
streamlit run app.py
```

### Web features

- **Encrypt** - upload file, passphrase + repeat, advanced PBKDF2 iterations + chunk size; download encrypted `.cvlt`; plaintext + ciphertext SHA-256; no recovery if passphrase lost.
- **Decrypt** - upload `.cvlt`, passphrase; verify + download restored output; rejection message on wrong passphrase / tamper.
- **Inspect header** - no passphrase; header fields + byte map; header stored in clear; protected by authentication on decryption.
- **Tamper lab** - seal short message; choose chunk size; apply no-tampering control or attacks; see changed bytes; authentication accepted/rejected; seal again with fresh salt + nonce.
- **Files are processed in memory on the machine running Streamlit**, outputs are returned as downloads, not committed or shared; no repo runtime data is added.

---

## Run tests

```bash
pytest -v
```

```powershell
pytest -v
```

```bat
pytest -v
```

**Full suite verification:** 69 collected; on this Windows environment **68 passed + 1 skipped**; the skipped test is `test_shred_refuses_symlink`, which needs symlink creation; symlink-capable environments can run it. Symlink test is platform-specific, not a failed check. `git diff --check` passes.

**Verified manually:** CLI encrypt/inspect/decrypt; byte-for-byte roundtrip; SHA-256; multi-chunk; wrong passphrase; ciphertext + header tamper; truncation; append; reordering + duplication; no partial output; existing output preserved; shred temp source; streaming; `.cvlt`; Streamlit rendered **Encrypt**, **Decrypt**, **Inspect header**, **Tamper lab**; no-tampering accepted; `Flip one bit` rejected; no console errors.

---

## Files

- `cryptvault.py` - encryption + command-line tool
- `app.py` - Streamlit page
- `tests/test_cryptvault.py` - 69 tests; one platform-specific symlink test can skip
- `requirements.txt` - libraries
- Runtime `.cvlt`, restored, temp files are not repo files.

---

## Cryptographic format notes

```text
MAGIC       b"CVLT"
VERSION     2 current; 1 legacy decrypt-only
HEADER_SIZE 37 bytes
SALT_LEN    16
NONCE       8-byte random prefix + 32-bit big-endian chunk counter = 12 bytes
TAG_LEN     16
KEY_LEN     32 (AES-256)
AAD         header || chunk_index || final_chunk_flag
KDF         PBKDF2-HMAC-SHA256
CIPHER      AES-256-GCM per chunk
```

Source details are in `cryptvault.py`. **Header metadata is clear; payload is encrypted; integrity-protected header edits still fail.**

---

## Runtime + repo hygiene

- Don't commit passphrases, `.cvlt`, decrypted outputs, test artifacts, `.pytest_cache`, `__pycache__`, `.venv`.
- Build/runtime scratch should stay outside repo or ignored.
- Backups must include `.cvlt`, but passphrase recovery is separate; losing passphrase loses data.
- `inspect` can read header but cannot recover key without passphrase.

---

## Author

Aun Haider Niazi, BS Information Engineering Technology, Foundation University Islamabad (FUSST)
