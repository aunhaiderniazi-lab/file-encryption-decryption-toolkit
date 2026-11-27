"""
CryptVault — dark-mode Streamlit interface.

    streamlit run app.py

Encrypt, decrypt and inspect .cvlt files, and break one on purpose in the tamper lab.
Files are processed in memory on the machine running Streamlit; nothing is written to disk.
"""

from __future__ import annotations

import hashlib
import html
import io

import streamlit as st

import cryptvault as cv

DEMO_ITERATIONS = cv.MIN_ITERATIONS  # keeps the tamper lab responsive; real files default to 600k
CHUNK_CHOICES = {"64 KiB": 64 << 10, "256 KiB": 256 << 10, "1 MiB": 1 << 20, "4 MiB": 4 << 20}

CSS = """
@import url('https://fonts.googleapis.com/css2?family=Manrope:wght@400;500;700&family=JetBrains+Mono:wght@400;600&display=swap');
html, body, .stApp, .stMarkdown, button, input, textarea { font-family: 'Manrope', system-ui, sans-serif; }
.cv-title { font-size: 2.2rem; font-weight: 700; letter-spacing: -0.02em; margin: 0; line-height: 1.15; }
.cv-sub { color: #8D9BB5; margin: .35rem 0 1.2rem; max-width: 60ch; line-height: 1.55; }
.cv-map { font-family: 'JetBrains Mono', ui-monospace, Menlo, monospace; font-size: .82rem; margin: .4rem 0 .6rem; overflow-x: auto; padding-bottom: 4px; }
.cv-map .row { display: flex; align-items: center; gap: 3px; margin-bottom: 3px; white-space: nowrap; }
.cv-map .off { color: #5B6A87; width: 3.4em; flex: none; }
.cv-map .b { flex: none; width: 1.95em; padding: 5px 0; text-align: center; border-radius: 3px; }
.f-magic, .f-version { background: #223048; color: #B7C4DD; }
.f-iterations { background: #3B2E17; color: #F0B35B; }
.f-chunk { background: #2E2750; color: #B7A6F5; }
.f-salt { background: #143640; color: #6CC4D6; }
.f-nonce { background: #163A2D; color: #6FD1A5; }
.ct { background: #1A2336; color: #9AA8C4; }
.tag { background: #2A2230; color: #D69AC0; }
.extra { background: #30252A; color: #E6B0A0; }
.cv-map .b.chg { outline: 2px solid #E8707A; background: #4A2230; color: #FFE3E6; }
.cv-legend { display: flex; flex-wrap: wrap; gap: 6px 14px; font-size: .8rem; color: #8D9BB5; margin-bottom: .75rem; }
.cv-legend i { display: inline-block; width: .8rem; height: .8rem; border-radius: 3px; margin-right: 5px; vertical-align: -1px; }
.cv-verdict { border-left: 4px solid #6FD1A5; background: #172033; border-radius: 4px; padding: .8rem 1rem; margin: .5rem 0 1rem; }
.cv-verdict.bad { border-left-color: #E8707A; }
.cv-verdict b { display: block; margin-bottom: .2rem; }
.cv-verdict code { white-space: pre-wrap; }
"""

LEGEND = [("f-magic", "magic, version"), ("f-iterations", "KDF iterations"), ("f-chunk", "chunk size"),
          ("f-salt", "salt"), ("f-nonce", "nonce"), ("ct", "ciphertext"), ("tag", "chunk tag"),
          ("extra", "appended")]


# --------------------------------------------------------------------------- #
# Byte map (hero element of Inspect + Tamper lab)
# --------------------------------------------------------------------------- #
LAYOUT = [("magic", 0, 4), ("version", 4, 5), ("iterations", 5, 9),
          ("salt", 9, 25), ("nonce", 25, 33), ("chunk", 33, 37)]


def classify(i: int, ref: bytes) -> tuple[str, str]:
    """(css class, label) for byte i, using the layout of the untampered reference file."""
    v1 = len(ref) > 4 and ref[4] == cv.LEGACY_VERSION
    if i < cv.HEADER_SIZE:
        for name, start, end in LAYOUT:
            if v1 and name == "chunk":
                continue
            end = 37 if v1 and name == "nonce" else end
            if start <= i < end:
                return "f-" + name, f"header: {name}"
    if i >= len(ref):
        return "extra", "appended byte"
    body, j = len(ref) - cv.HEADER_SIZE, i - cv.HEADER_SIZE
    if v1:
        k, start, end = 0, 0, body
    else:
        size = int.from_bytes(ref[33:37], "big") + cv.TAG_LEN
        k = j // size
        start, end = k * size, min(k * size + size, body)
    return ("tag", f"chunk {k} tag") if j - start >= end - start - cv.TAG_LEN else ("ct", f"chunk {k} ciphertext")


def byte_map(data: bytes, ref: bytes | None = None, changed: frozenset = frozenset()) -> str:
    ref = data if ref is None else ref
    rows = []
    for off in range(0, len(data), 16):
        cells = []
        for i in range(off, min(off + 16, len(data))):
            cls, label = classify(i, ref)
            extra = " chg" if i in changed else ""
            cells.append(f'<span class="b {cls}{extra}" title="byte {i}, {label}">{data[i]:02x}</span>')
        rows.append(f'<div class="row"><span class="off">{off:04x}</span>{"".join(cells)}</div>')
    return f'<div class="cv-map">{"".join(rows)}</div>'


def legend(classes: set[str] | None = None) -> str:
    items = [f'<span><i class="{c}"></i>{html.escape(t)}</span>' for c, t in LEGEND if classes is None or c in classes]
    return f'<div class="cv-legend">{"".join(items)}</div>'


def verdict(ok: bool, title: str, body: str) -> None:
    st.markdown(f'<div class="cv-verdict{"" if ok else " bad"}"><b>{html.escape(title)}</b>'
                f'<code>{html.escape(body)}</code></div>', unsafe_allow_html=True)


# --------------------------------------------------------------------------- #
# Tamper lab logic (pure functions, easy to test)
# --------------------------------------------------------------------------- #
ATTACKS = [
    "No tampering (control)",
    "Flip one bit",
    "Drop the last chunk",
    "Swap the first two chunks",
    "Duplicate the first chunk",
    "Append bytes",
    "Lower the KDF iteration count",
    "Use the wrong passphrase",
]


def apply_attack(name: str, blob: bytes, offset: int = 0, bit: int = 0) -> tuple[bytes, str | None]:
    """Returns (tampered blob, reason it cannot be applied or None)."""
    hl, size = cv.HEADER_SIZE, int.from_bytes(blob[33:37], "big") + cv.TAG_LEN
    nchunks = -(-(len(blob) - hl) // size)
    if name == "Flip one bit":
        out = bytearray(blob)
        out[offset] ^= 1 << bit
        return bytes(out), None
    if name in ("Drop the last chunk", "Swap the first two chunks", "Duplicate the first chunk") and nchunks < 2:
        return blob, "This message fits in one chunk; shorten the chunk size or lengthen the message."
    if name == "Drop the last chunk":
        return blob[: hl + (nchunks - 1) * size], None
    if name == "Swap the first two chunks":
        return blob[:hl] + blob[hl + size: hl + 2 * size] + blob[hl: hl + size] + blob[hl + 2 * size:], None
    if name == "Duplicate the first chunk":
        return blob[: hl + size] + blob[hl: hl + size] + blob[hl + size:], None
    if name == "Append bytes":
        return blob + b"\x00" * 8, None
    if name == "Lower the KDF iteration count":
        return blob[:5] + (1_000).to_bytes(4, "big") + blob[9:], None
    return blob, None


def diff_indexes(ref: bytes, new: bytes) -> frozenset:
    return frozenset(i for i in range(len(new)) if i >= len(ref) or ref[i] != new[i])


def seal_demo(message: str, passphrase: str, chunk: int) -> bytes:
    """Seal with a fresh salt and nonce on every call; never cache on secrets."""
    # No @st.cache_data: the passphrase would become a process-global cache key
    # and identical ciphertext would be handed to different sessions.
    return cv.encrypt_bytes(message.encode("utf-8"), passphrase, DEMO_ITERATIONS, chunk)[0]


# --------------------------------------------------------------------------- #
# Tabs
# --------------------------------------------------------------------------- #
class HashWriter:
    """Wraps a sink and hashes everything written to it, without buffering it."""

    def __init__(self, fh, digest):
        self.fh, self.digest = fh, digest

    def write(self, data):
        self.digest.update(data)
        return self.fh.write(data)

    def flush(self):
        return self.fh.flush()


class Tracked:
    """Wraps an upload so the progress bar advances as chunks are read."""

    def __init__(self, fh, total, callback):
        self.fh, self.total, self.callback, self.done = fh, total, callback, 0

    def read(self, n=-1):
        data = self.fh.read(n)
        self.done += len(data)
        self.callback(min(self.done / self.total, 1.0) if self.total else 1.0)
        return data


def passphrase_hint(pw: str) -> None:
    if pw and len(pw) < 12:
        st.caption("Short passphrases can be guessed offline. Use 12 or more characters, or several random words.")


def tab_encrypt() -> None:
    up = st.file_uploader("File to encrypt", key="enc_file")
    pw = st.text_input("Passphrase", type="password", key="enc_pw")
    pw2 = st.text_input("Repeat passphrase", type="password", key="enc_pw2")
    passphrase_hint(pw)
    with st.expander("Advanced"):
        iterations = st.number_input("PBKDF2 iterations", cv.MIN_ITERATIONS, 5_000_000, cv.DEFAULT_ITERATIONS,
                                     step=50_000, help="Higher is slower for attackers and for you.")
        chunk = CHUNK_CHOICES[st.selectbox("Chunk size", list(CHUNK_CHOICES), index=2)]

    if st.button("Encrypt file", type="primary", disabled=up is None):
        if not pw or pw != pw2:
            st.error("Passphrases are empty or do not match.")
        else:
            bar, out = st.progress(0.0), io.BytesIO()
            digest = hashlib.sha256()
            try:
                up.seek(0)
                res = cv.encrypt_stream(Tracked(up, up.size, bar.progress), HashWriter(out, digest),
                                        pw, int(iterations), chunk)
                res["ciphertext_sha256"] = digest.hexdigest()
                out.seek(0)
                st.session_state["enc"] = {"name": up.name + ".cvlt", "file": out, "meta": res}
            except Exception as exc:
                st.session_state.pop("enc", None)
                st.error(str(exc))
            bar.empty()

    enc = st.session_state.get("enc")
    if enc:
        meta = enc["meta"]
        verdict(True, f"Encrypted {meta['bytes_encrypted']:,} bytes in {meta['chunks']} chunk(s)",
                f"plaintext  sha256  {meta['plaintext_sha256']}\nciphertext sha256  {meta['ciphertext_sha256']}")
        st.download_button("Download encrypted file", enc["file"], enc["name"], "application/octet-stream")
        st.caption("Keep the passphrase safe. There is no recovery if it is lost.")


def tab_decrypt() -> None:
    up = st.file_uploader("Encrypted .cvlt file", key="dec_file")
    pw = st.text_input("Passphrase", type="password", key="dec_pw")
    if st.button("Decrypt file", type="primary", disabled=up is None):
        bar, out = st.progress(0.0), io.BytesIO()
        try:
            up.seek(0)
            res = cv.decrypt_stream(Tracked(up, up.size, bar.progress), out, pw)
            name = up.name[:-5] if up.name.endswith(".cvlt") else up.name + ".decrypted"
            out.seek(0)
            st.session_state["dec"] = {"name": name, "file": out, "meta": res}
        except Exception as exc:
            st.session_state.pop("dec", None)
            verdict(False, "Rejected", str(exc))
        bar.empty()

    dec = st.session_state.get("dec")
    if dec:
        verdict(True, f"Verified and decrypted {dec['meta']['bytes_restored']:,} bytes",
                f"sha256  {dec['meta']['restored_sha256']}")
        st.download_button("Download decrypted file", dec["file"], dec["name"], "application/octet-stream")


def tab_inspect() -> None:
    st.caption("The header is stored in the clear, so no passphrase is needed to read it.")
    up = st.file_uploader("Encrypted .cvlt file", key="ins_file")
    source = None
    if up is not None:
        up.seek(0)
        head, size = up.read(64), up.size
        up.seek(0)
        source = (head, size, up)
    elif st.session_state.get("enc"):
        data = st.session_state["enc"]["file"].getvalue()
        source = (data[:64], len(data), io.BytesIO(data))
        st.caption("Showing the file you just encrypted.")
    if source is None:
        return

    head, size, stream = source
    try:
        meta = cv.describe_header(head, size)
    except ValueError as exc:
        verdict(False, "Not a CryptVault file", str(exc))
        return
    hl = cv.HEADER_SIZE
    st.markdown(byte_map(head[:hl]) + legend({"f-magic", "f-iterations", "f-chunk", "f-salt", "f-nonce"}),
                unsafe_allow_html=True)
    st.table([{"field": k, "value": str(v)} for k, v in meta.items()])


def tab_lab() -> None:
    st.write("Seal a short message, damage it, and watch authentication refuse it. "
             "Highlighted bytes are the ones that changed.")
    message = st.text_area("Message", "Meet at the library at 14:00 on Friday. Bring the signed report, the printed budget and the red folder. Do not forward this message.")
    c1, c2 = st.columns(2)
    passphrase = c1.text_input("Passphrase", "demo passphrase")
    chunk = c2.selectbox("Chunk size (bytes)", [64, 128, 256], index=0)
    if not message or not passphrase:
        st.info("Enter a message and a passphrase.")
        return

    blob = seal_demo(message, passphrase, chunk)
    attack = st.radio("Tampering", ATTACKS)
    offset = bit = 0
    if attack == "Flip one bit":
        offset = st.slider("Byte offset", 0, len(blob) - 1, cv.HEADER_SIZE + 2)
        bit = st.slider("Bit", 0, 7, 0)
        st.caption(f"Byte {offset} belongs to: {classify(offset, blob)[1]}")

    tampered, problem = apply_attack(attack, blob, offset, bit)
    if problem:
        st.info(problem)
        return
    attempt_pw = "not-" + passphrase if attack == "Use the wrong passphrase" else passphrase

    st.markdown(byte_map(tampered, blob, diff_indexes(blob, tampered))
                + legend({"f-magic", "f-iterations", "f-chunk", "f-salt", "f-nonce", "ct", "tag", "extra"}),
                unsafe_allow_html=True)
    removed = len(blob) - len(tampered)
    if removed > 0:
        st.caption(f"{removed} byte(s) removed from the end or middle of the file.")

    try:
        plaintext = cv.decrypt_bytes(tampered, attempt_pw)[0]
        verdict(True, "Accepted: every chunk authenticated", plaintext.decode("utf-8", "replace"))
    except Exception as exc:
        verdict(False, f"Rejected ({type(exc).__name__})", str(exc))

    if st.button("Seal again with a fresh salt and nonce"):
        st.rerun()


def main() -> None:
    st.set_page_config(page_title="CryptVault", layout="centered")
    st.markdown(f"<style>{CSS}</style>", unsafe_allow_html=True)
    st.markdown('<p class="cv-title">CryptVault</p>'
                '<p class="cv-sub">Encrypt files with AES-256-GCM. Any change to the ciphertext, '
                'or to the header that describes it, makes decryption fail.</p>', unsafe_allow_html=True)
    encrypt, decrypt, inspect, lab = st.tabs(["Encrypt", "Decrypt", "Inspect header", "Tamper lab"])
    with encrypt:
        tab_encrypt()
    with decrypt:
        tab_decrypt()
    with inspect:
        tab_inspect()
    with lab:
        tab_lab()


if __name__ == "__main__":
    main()
