# CryptVault

A command-line tool and web page for encrypting files with a passphrase. It uses AES-256-GCM, so the file can't be read or changed without the passphrase.

## How it works

- The passphrase becomes a key with PBKDF2-HMAC-SHA256 (600,000 rounds by default).
- Files are encrypted in 1 MiB chunks, so large files don't need to fit in memory.
- Each chunk is checked when you decrypt. If anything was changed, removed, reordered or added, decryption fails.
- The file header is included in each chunk's check, so editing the header also fails.
- If decryption fails, no partial output file is kept.

The file format is described in the code comments in `cryptvault.py`.

## Files

- `cryptvault.py`: the encryption code and command-line tool
- `app.py`: a Streamlit page with encrypt, decrypt, header inspection and a tamper demo
- `tests/test_cryptvault.py`: 67 tests
- `requirements.txt`: the libraries needed

## Setup and run

```
pip install -r requirements.txt
```

Command line:

```
python cryptvault.py encrypt report.pdf
python cryptvault.py decrypt report.pdf.cvlt -o report_restored.pdf
python cryptvault.py inspect report.pdf.cvlt
```

Web page:

```
streamlit run app.py
```

Tests:

```
pytest -v
```

## Limits

- A weak passphrase is still easy to guess. The key derivation slows guessing down but can't fix a short passphrase.
- Secure deletion is best effort. On SSDs and in synced folders, old copies may remain.
- There is no recovery. If you lose the passphrase, the file can't be decrypted.
- I have not reviewed this code with a security expert.

## What I found hardest

[Aun: 2-3 lines in your own words.]

## Author

Aun Haider Niazi, BS Information Engineering Technology, Foundation University Islamabad (FUSST)
