"""
CryptVault - dark-mode Streamlit interface
Author: Aun Haider Niazi (BS IT, FUSST)
Run: streamlit run app.py
"""
import hashlib
import io
import struct

import pandas as pd
import streamlit as st

import cryptvault as cv

st.set_page_config(page_title="CryptVault", page_icon="🔐", layout="wide")
st.markdown("""
<style>
  .stApp { background-color: #0e1117; color: #fafafa; }
  .stButton>button { background-color: #238636; color: white; border: none; }
  .stButton>button:hover { background-color: #2ea043; color: white; }
  .footer { color: #8b949e; font-size: 12px; text-align: center; margin-top: 40px; }
  .footer b { color: #c9d1d9; }
</style>
""", unsafe_allow_html=True)

ITERATIONS = [100_000, 300_000, 600_000, 1_000_000]
CHUNKS = {"64 KiB": 64 << 10, "256 KiB": 256 << 10, "1 MiB": 1 << 20, "4 MiB": 4 << 20}
ATTACKS = [
    "None (control)",
    "Flip one ciphertext bit",
    "Modify header: KDF iterations",
    "Modify header: nonce prefix",
    "Modify header: chunk size",
    "Delete the final chunk (truncate)",
    "Swap the first two chunks",
    "Append extra bytes",
    "Use the wrong passphrase",
]


def apply_tamper(blob: bytes, attack: str, pos: int = 0):
    """Returns (tampered_blob, description) for the integrity demo."""
    b = bytearray(blob)
    h = cv.parse_header(bytes(b))
    block = h["chunk_size"] + cv.TAG_LEN
    n_blocks = -(-(len(b) - cv.HEADER_SIZE) // block)
    if attack == "Flip one ciphertext bit":
        i = cv.HEADER_SIZE + pos % (len(b) - cv.HEADER_SIZE)
        b[i] ^= 0x01
        return bytes(b), f"Flipped 1 bit at byte offset {i}"
    if attack == "Modify header: KDF iterations":
        b[5:9] = struct.pack(">I", h["iterations"] + 1)
        return bytes(b), f"Iterations {h['iterations']:,} -> {h['iterations'] + 1:,}"
    if attack == "Modify header: nonce prefix":
        b[25] ^= 0x01
        return bytes(b), "Flipped 1 bit of the nonce prefix (byte 25)"
    if attack == "Modify header: chunk size":
        b[33:37] = struct.pack(">I", h["chunk_size"] * 2)
        return bytes(b), f"Chunk size {h['chunk_size']} -> {h['chunk_size'] * 2}"
    if attack == "Delete the final chunk (truncate)" and n_blocks >= 2:
        return bytes(b[:cv.HEADER_SIZE + (n_blocks - 1) * block]), "Removed the last chunk cleanly at a chunk boundary"
    if attack == "Swap the first two chunks" and n_blocks >= 2:
        s = cv.HEADER_SIZE
        b[s:s + 2 * block] = bytes(b[s + block:s + 2 * block]) + bytes(b[s:s + block])
        return bytes(b), "Swapped chunk 0 and chunk 1"
    if attack == "Append extra bytes":
        return bytes(b) + b"\x00" * 16, "Appended 16 zero bytes"
    return bytes(b), "No modification"


def short(hexstr: str) -> str:
    return hexstr[:16] + "..." + hexstr[-8:]


st.title("🔐 CryptVault")
st.caption("Authenticated file encryption · AES-256-GCM · chunked streaming · by Aun Haider Niazi (FUSST)")
tab_enc, tab_dec, tab_ins, tab_demo = st.tabs(["🔒 Encrypt", "🔓 Decrypt", "🔎 Inspect header", "🧪 Tamper demo"])

with tab_enc:
    up = st.file_uploader("File to encrypt", key="enc_up")
    c1, c2 = st.columns(2)
    pw = c1.text_input("Passphrase", type="password", key="enc_pw")
    pw2 = c2.text_input("Confirm passphrase", type="password", key="enc_pw2")
    iters = c1.select_slider("PBKDF2 iterations", ITERATIONS, value=cv.DEFAULT_ITERATIONS, format_func=lambda x: f"{x:,}")
    chunk_label = c2.select_slider("Chunk size", list(CHUNKS), value="1 MiB")
    if st.button("Encrypt", key="enc_btn"):
        if not up or not pw:
            st.warning("Choose a file and enter a passphrase.")
        elif pw != pw2:
            st.error("Passphrases do not match.")
        else:
            with st.spinner("Deriving key and encrypting..."):
                blob, info = cv.encrypt_bytes(up.getvalue(), pw, iters, CHUNKS[chunk_label])
            st.session_state["enc"] = (up.name + ".cvlt", blob, info)
    if "enc" in st.session_state:
        name, blob, info = st.session_state["enc"]
        st.success(f"Encrypted into {info['chunks']} chunk(s) of up to {info['chunk_size']:,} bytes.")
        m1, m2, m3 = st.columns(3)
        m1.metric("Plaintext", f"{info['bytes_encrypted']:,} B")
        m2.metric("Encrypted file", f"{len(blob):,} B")
        m3.metric("Overhead", f"{len(blob) - info['bytes_encrypted']:,} B")
        st.code(f"Plaintext SHA-256 : {info['plaintext_sha256']}\nCiphertext SHA-256: {hashlib.sha256(blob).hexdigest()}")
        st.download_button("Download .cvlt", blob, file_name=name, key="enc_dl")

with tab_dec:
    up = st.file_uploader("Encrypted .cvlt file", key="dec_up")
    pw = st.text_input("Passphrase", type="password", key="dec_pw")
    if st.button("Verify & decrypt", key="dec_btn"):
        if not up or not pw:
            st.warning("Choose a .cvlt file and enter the passphrase.")
        else:
            st.session_state.pop("dec", None)
            try:
                with st.spinner("Authenticating every chunk..."):
                    plain, info = cv.decrypt_bytes(up.getvalue(), pw)
                out_name = up.name[:-5] if up.name.endswith(".cvlt") else up.name + ".decrypted"
                st.session_state["dec"] = (out_name, plain, info)
            except (PermissionError, ValueError) as exc:
                st.error(f"❌ {exc}")
    if "dec" in st.session_state:
        name, plain, info = st.session_state["dec"]
        st.success(f"✅ Authenticated. Restored {info['bytes_restored']:,} bytes.")
        st.code(f"Restored SHA-256: {info['restored_sha256']}")
        st.download_button("Download decrypted file", plain, file_name=name, key="dec_dl")

with tab_ins:
    up = st.file_uploader("Any .cvlt file (no passphrase needed)", key="ins_up")
    if up:
        data = up.getvalue()
        try:
            meta = cv.describe_header(data[:cv.HEADER_SIZE], len(data))
            st.table(pd.DataFrame({"field": list(meta), "value": [str(v) for v in meta.values()]}))
            st.caption("Header layout (37 bytes): magic 4 | version 1 | iterations 4 | salt 16 | nonce prefix 8 | chunk size 4. "
                       "Every chunk's GCM tag also covers this header.")
        except ValueError as exc:
            st.error(str(exc))

with tab_demo:
    st.write("Encrypt a message, tamper with the result, and watch AES-GCM reject it.")
    text = st.text_area("Message", "Transfer Rs 10,000 to account 1001. Approved by: Aun Haider Niazi. " * 4, height=100)
    demo_pw = st.text_input("Demo passphrase", "demo-passphrase", key="demo_pw")
    attack = st.selectbox("Attack", ATTACKS)
    pos = st.slider("Byte position (for bit flip)", 0, 400, 10)
    if st.button("Run demo", key="demo_btn"):
        if not text or not demo_pw:
            st.warning("Enter a message and passphrase.")
        else:
            blob, info = cv.encrypt_bytes(text.encode(), demo_pw, cv.MIN_ITERATIONS, 64)
            bad, note = apply_tamper(blob, attack, pos)
            guess = "wrong-passphrase" if attack == "Use the wrong passphrase" else demo_pw
            if attack == "Use the wrong passphrase":
                note = "Decrypting with a different passphrase"
            left, right = st.columns(2)
            with left:
                st.subheader("Untouched")
                st.caption(f"{len(blob):,} bytes · {info['chunks']} chunks of 64 B")
                st.success("✅ Authenticated, plaintext restored")
                st.code(cv.decrypt_bytes(blob, demo_pw)[0].decode()[:120])
            with right:
                st.subheader("After the attack")
                changed = sum(x != y for x, y in zip(blob, bad)) + abs(len(blob) - len(bad))
                st.caption(f"{note} · {changed} byte(s) differ")
                try:
                    out, _ = cv.decrypt_bytes(bad, guess)
                    st.success("✅ Authenticated (expected only for the control)")
                    st.code(out.decode()[:120])
                except (PermissionError, ValueError) as exc:
                    st.error(f"❌ Rejected: {exc}")
                    st.caption("No plaintext is released for a failed file.")

st.markdown('<div class="footer">Built by <b>Aun Haider Niazi</b> · BS Information Engineering Technology · FUSST</div>',
            unsafe_allow_html=True)
