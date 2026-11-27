"""
CryptVault Web UI — Dark-Mode Cybersecurity Dashboard
-----------------------------------------------------
Author: Aun Haider Niazi
Program: BS Information Engineering Technology (FUSST)

Provides an interactive Streamlit interface for:
1. Authenticated AES-256-GCM file encryption & decryption
2. Cryptographic header inspection (.cvlt metadata)
3. Tamper-detection & integrity verification demo (bit-flip simulation)
"""

import hashlib
import struct
import tempfile
from pathlib import Path

import streamlit as st

from cryptvault import (
    DEFAULT_ITERATIONS,
    HEADER_FMT,
    HEADER_SIZE,
    MAGIC,
    decrypt_file,
    encrypt_file,
)

st.set_page_config(
    page_title="CryptVault — AES-256-GCM File Security",
    page_icon="🔐",
    layout="wide",
)

st.markdown(
    """
    <style>
      .stApp { background-color: #0e1117; color: #fafafa; }
      .stButton>button { background-color: #238636; color: white; border: none; }
      .stButton>button:hover { background-color: #2ea043; color: white; }
      .footer { color: #8b949e; font-size: 12px; text-align: center; margin-top: 40px; }
      .footer b { color: #c9d1d9; }
    </style>
    """,
    unsafe_allow_html=True,
)

st.title("🔐 CryptVault — File Encryption & Decryption Toolkit")
st.caption(
    "Authenticated AES-256-GCM · PBKDF2-HMAC-SHA256 (600,000 iterations) · "
    "Built by Aun Haider Niazi (FUSST)"
)

tab_enc, tab_dec, tab_tamper = st.tabs(
    ["🔒 Encrypt File", "🔓 Decrypt File", "🛡️ Header & Tamper Lab"]
)

with tab_enc:
    st.subheader("Encrypt Any File (AES-256-GCM)")
    uploaded = st.file_uploader("Select file to encrypt", key="enc_upload")
    col1, col2 = st.columns(2)
    with col1:
        pwd = st.text_input("Passphrase", type="password", key="enc_pwd")
    with col2:
        pwd_confirm = st.text_input("Confirm passphrase", type="password", key="enc_pwd2")
    iters = st.slider(
        "PBKDF2-HMAC-SHA256 Iterations",
        min_value=100_000,
        max_value=1_000_000,
        value=DEFAULT_ITERATIONS,
        step=50_000,
    )

    if st.button("Encrypt & Generate .cvlt", use_container_width=True):
        if not uploaded:
            st.warning("Upload a file first.")
        elif not pwd:
            st.warning("Enter a passphrase.")
        elif pwd != pwd_confirm:
            st.error("Passphrases do not match.")
        else:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                src = tmp_dir / uploaded.name
                out = tmp_dir / f"{uploaded.name}.cvlt"
                src.write_bytes(uploaded.getvalue())
                info = encrypt_file(src, out, pwd, iterations=iters)
                encrypted_bytes = out.read_bytes()

            st.success("Encrypted and authenticated with AES-256-GCM.")
            st.code(
                f"Plaintext SHA-256 : {info['plaintext_sha256']}\n"
                f"Ciphertext SHA-256: {info['ciphertext_sha256']}\n"
                f"KDF Iterations    : {info['iterations']:,}",
                language="text",
            )
            st.download_button(
                label=f"⬇️ Download {uploaded.name}.cvlt",
                data=encrypted_bytes,
                file_name=f"{uploaded.name}.cvlt",
                mime="application/octet-stream",
                use_container_width=True,
            )

with tab_dec:
    st.subheader("Decrypt & Verify (.cvlt)")
    enc_file = st.file_uploader("Upload .cvlt encrypted file", type=["cvlt"], key="dec_upload")
    dec_pwd = st.text_input("Passphrase", type="password", key="dec_pwd")

    if st.button("Authenticate & Decrypt", use_container_width=True):
        if not enc_file:
            st.warning("Upload a .cvlt file first.")
        elif not dec_pwd:
            st.warning("Enter the passphrase used during encryption.")
        else:
            with tempfile.TemporaryDirectory() as tmp:
                tmp_dir = Path(tmp)
                in_path = tmp_dir / enc_file.name
                restored_name = (
                    enc_file.name[:-5]
                    if enc_file.name.endswith(".cvlt")
                    else f"{enc_file.name}.decrypted"
                )
                out_path = tmp_dir / restored_name
                in_path.write_bytes(enc_file.getvalue())

                try:
                    info = decrypt_file(in_path, out_path, dec_pwd)
                    restored_bytes = out_path.read_bytes()
                    st.success(f"Authentication tag verified! Restored `{restored_name}`.")
                    st.code(
                        f"Restored SHA-256: {info['restored_sha256']}\n"
                        f"Bytes Restored  : {info['bytes_restored']:,}",
                        language="text",
                    )
                    st.download_button(
                        label=f"⬇️ Download {restored_name}",
                        data=restored_bytes,
                        file_name=restored_name,
                        mime="application/octet-stream",
                        use_container_width=True,
                    )
                except Exception as exc:
                    st.error(f"Decryption blocked: {exc}")

with tab_tamper:
    st.subheader("Cryptographic Header Inspection & Tamper Simulation")
    st.write(
        "Inspect unencrypted header metadata or flip a single bit in a `.cvlt` file "
        "to verify that **AES-256-GCM** immediately rejects tampered ciphertext or headers."
    )
    lab_file = st.file_uploader("Upload .cvlt file to inspect or tamper-test", type=["cvlt"], key="lab_upload")
    lab_pwd = st.text_input("Passphrase (optional — required for bit-flip test)", type="password", key="lab_pwd")

    if lab_file:
        raw = bytearray(lab_file.getvalue())
        if len(raw) < HEADER_SIZE + 16:
            st.error("Invalid or truncated .cvlt file.")
        else:
            magic, version, iterations, salt, nonce = struct.unpack(HEADER_FMT, raw[:HEADER_SIZE])
            if magic != MAGIC:
                st.error("Missing CVLT magic bytes.")
            else:
                st.code(
                    f"Magic Bytes      : {magic.decode('ascii')}\n"
                    f"Format Version   : {version}\n"
                    f"KDF              : PBKDF2-HMAC-SHA256 ({iterations:,} iterations)\n"
                    f"Salt (16 bytes)  : {salt.hex()}\n"
                    f"Nonce (12 bytes) : {nonce.hex()}\n"
                    f"Ciphertext + Tag : {len(raw) - HEADER_SIZE:,} bytes\n"
                    f"File SHA-256     : {hashlib.sha256(raw).hexdigest()}",
                    language="text",
                )

                if st.button("Simulate 1-Bit Ciphertext Tampering & Test Decryption"):
                    if not lab_pwd:
                        st.warning("Enter the passphrase above to run the tamper test.")
                    else:
                        tampered = bytearray(raw)
                        tampered[-1] ^= 0x01  # Flip 1 bit in the authentication tag/ciphertext
                        with tempfile.TemporaryDirectory() as tmp:
                            t_path = Path(tmp) / "tampered.cvlt"
                            t_path.write_bytes(bytes(tampered))
                            try:
                                decrypt_file(t_path, None, lab_pwd)
                                st.error("Unexpected success — tampering was not detected!")
                            except PermissionError as err:
                                st.success(f"Tamper attack thwarted! `{err}`")

st.markdown(
    '<div class="footer">Built by <b>Aun Haider Niazi</b><br>'
    "Cybersecurity Project · BS Information Engineering Technology — FUSST</div>",
    unsafe_allow_html=True,
)
