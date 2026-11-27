# 🔐 CryptVault — Authenticated File Encryption & Decryption Toolkit

**Author:** Aun Haider Niazi  
**Program:** BS Information Engineering Technology — Foundation University School of Science and Technology (FUSST)  

## 📌 Overview
**CryptVault** is an upgraded, cybersecurity-focused file encryption and decryption toolkit offering both a **CLI (`cryptvault.py`)** and a **dark-mode Streamlit web interface (`app.py`)**. Instead of basic unauthenticated encryption, it implements **Authenticated Encryption with Associated Data (AEAD)** using **AES-256-GCM** and **PBKDF2-HMAC-SHA256** key derivation.

## 🛡️ Security Upgrades & Architecture
1. **Authenticated Encryption (AES-256-GCM):** Provides both confidentiality and cryptographic integrity, immediately rejecting wrong passphrases or single-bit ciphertext modifications via GCM authentication tags.
2. **OWASP-Aligned Key Derivation:** Uses `PBKDF2-HMAC-SHA256` (default **600,000 iterations**) with a fresh **16-byte CSPRNG salt** (`secrets.token_bytes`) per file to defeat rainbow tables and slow down brute-force attacks.
3. **Header Authentication via AAD:** Packs file metadata (`CVLT` magic bytes, version, iteration count, salt, and 96-bit nonce) into a binary header bound as **Additional Authenticated Data (AAD)**—preventing header downgrade or parameter-tampering attacks.
4. **Atomic Writes & Secure Shredding:** Writes via `.tmp` atomic replacement (`Path.replace`) to prevent partial file corruption and supports multi-pass random + zero overwrite (`--shred`) before unlinking plaintext files.
5. **Interactive Tamper Lab & Pytest Suite:** Includes a built-in 1-bit tamper simulator in the UI and automated `pytest` security tests (`tests/test_cryptvault.py`).

## ⚠️ Threat Model
* **Protects Against:** Unauthorized offline access to stored files, passive interception, ciphertext bit-flipping, header parameter tampering, and rainbow-table key recovery.
* **Out of Scope:** Active keyloggers/malware on an unlocked host, memory-dump attacks while unlocked, or weak user-chosen passphrases.

## 🚀 Quick Start
```bash
git clone https://github.com/aunhaiderniazi-lab/file-encryption-decryption-toolkit.git
cd file-encryption-decryption-toolkit
pip install -r requirements.txt

# Launch Dark-Mode Web UI
streamlit run app.py

# Or use the CLI
python cryptvault.py encrypt secret.pdf --shred
python cryptvault.py inspect secret.pdf.cvlt
python cryptvault.py decrypt secret.pdf.cvlt

# Run Security Tests
pytest -v
```
