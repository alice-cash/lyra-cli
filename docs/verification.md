# How Verification Works

**Lyra** combines a two-tier cryptographic commitment scheme (salted SHA-256 Merkle seed trees paired with a SHA-512 hash-chained receipt log) and RFC 3161 trusted timestamps. This design proves *when* recorded terminal bytes and millisecond timing events existed—even after redacting sensitive output.

---

## 1. Two-Tier Cryptographic Architecture

Lyra separates byte-level selective disclosure from session-level integrity:

1. **Byte Commitments (`SHA-256` + GGM Seed Trees):**
   * Each checkpoint divides new terminal output into consecutive blocks of at most **4,096 bytes**.
   * Every block gets a fresh 32-byte random seed. Child seeds are derived down a binary tree using `HMAC-SHA-256(parent_seed, 0x00)` (left) and `HMAC-SHA-256(parent_seed, 0x01)` (right).
   * At each 1-byte leaf, the derived 32-byte value serves as a per-byte salt: `SHA-256(0x00 || byte || salt)`. Internal nodes combine child digests with domain separation: `SHA-256(0x01 || left || right)`.
   * Because every redacted byte is committed with a 32-byte cryptographic salt, recipients cannot brute-force short secrets (such as PINs, passwords, or API keys) from their hashes.

2. **Checkpoint Statements & Hash Chaining (`SHA-512` + RFC 3161):**
   * Every **`checkpoint_seconds`** (default **15 seconds**, whenever new output arrives), Lyra hashes the ordered concatenation of that interval's 4,096-byte block roots into a checkpoint commitment (`lyra-interval-v1`).
   * Each checkpoint statement embeds the **SHA-512 digest of the previous checkpoint's complete `.tsr` receipt** (starting from 128 zeroes for `block-00000001`).
   * Lyra submits each checkpoint statement to your configured Timestamp Authority (`tsa_url`) and saves the signed RFC 3161 receipt (`block-NNNNNNNN.tsr`).

```text
[ Checkpoint 1 (0–15s) ]                      [ Checkpoint 2 (15–30s) ]
  4 KiB Block Roots (SHA-256)                   Prev TSR (SHA-512) + Block Roots
             │                                                │
    block-00000001 ──► [TSA] ──► block-00000001.tsr           │
                                        │                     ▼
                                        └── chained into ──► block-00000002 ──► [TSA] ──► .tsr
```

### Why Hash Chaining Matters
Because `block-00000001.tsr` is both signed by an external TSA *and* hashed into `block-00000002`, earlier output cannot be retroactively modified or truncated without breaking every subsequent checkpoint and invalidating later TSA receipts. When the session exits, Lyra seals the complete session index (`lyra-final-v4`) under `final.sha512` and `final.sha512.tsr`.

---

## 2. How Verifiable Redaction Works

When you export a redacted copy via `--playback` or `--redact`:

* **Asterisk Substitution:** Selected byte ranges in `output.bin` and `session.cast` are overwritten with literal asterisks (`*`, `0x2A`), preserving exact byte offsets, line lengths, and playback timing.
* **Compact Preorder Witness (`witness.bin`):** Instead of revealing the block's root seed (which would derive salts for every byte), Lyra emits a preorder traversal of each 4,096-byte tree using three tags:
  * `0x00` + 32-byte subtree hash: Entire subtree is redacted; all corresponding bytes in `output.bin` must be `*`.
  * `0x01` + 32-byte subtree seed: Entire subtree is visible; the verifier derives all descendant salts locally via HMAC-SHA-256.
  * `0x02`: Mixed subtree; followed recursively by left and right child records.
* **Genuine vs. Redacted Asterisks:** Because genuine `*` characters on screen sit inside visible (`0x01`) subtrees while redacted ranges sit inside opaque (`0x00`) subtrees, `witness.bin` cryptographically distinguishes redacted placeholders from literal asterisks originally printed by the terminal.
* **Playback & Export Sealing:** Lyra regenerates `session.cast` deterministically from the redacted `output.bin` and the signed `timing` log, records optional redaction reasons in `redaction.json`, and signs the entire export package (`redaction.sha512` + `redaction.sha512.tsr`).

*(Note: Echo-disabled terminal input—such as password prompts—is never captured in the output stream.)*

---

## 3. What Verification Validates

Recipients can verify a disclosure package offline using only **Python 3**, **OpenSSL**, and an independently trusted CA bundle—without needing the .NET runtime:

```sh
python3 -I /trusted/path/verify.py /path/to/export --ca /trusted/tsa-ca.pem
```

`verify.py` (and `lyra --verify DIRECTORY`) performs the following checks in order:

1. **Final Manifest & Index (`final.sha512`):** Authenticates `final.sha512.tsr` against the trusted CA bundle and verifies the `lyra-final-v4` index, which binds the session ID, total byte count, checkpoint count, final receipt tip, timing file, and tool hashes (`README.md` and `verify.py`).
2. **Rolling Checkpoint Chain (`blocks/block-*`):** Verifies each `.tsr` signature, confirms every checkpoint links to the SHA-512 hash of the preceding receipt, and reconstructs each interval's SHA-256 Merkle commitment from `output.bin` and `witness.bin` (or `salts.bin` for unredacted private sessions).
3. **Diagnostic Bit-Flip Detection:** If a checkpoint commitment fails on a visible byte, `verify.py` checks whether a single-bit change (e.g., storage or transfer corruption) reproduces the signed digest and reports the exact zero-based byte offset.
4. **Deterministic Playback (`session.cast`):** Rebuilds the asciicast v2 JSON stream byte-for-byte from `output.bin` and the signed `timing` file, ensuring displayed playback matches the verified stream.
5. **Export Manifest (`redaction.sha512`):** Verifies the export-time TSA receipt and checksums every file in the disclosure package, surfacing stated redaction reasons only if `redaction.json` matches the signed manifest.
6. **Encrypted Archive (`--archive`, optional):** If an encrypted full backup (`output.gpg`) is provided, checks its SHA-512 digest against the signed index.

> **Trust Boundaries:** A valid timestamp proves **integrity** (no unrecorded edits occurred after each checkpoint) and **existence time** (the committed bytes and timing existed no later than the TSA's attested time). It does not authenticate operator identity or guarantee that remote server output was truthful.

---

## 4. Configuration Reference

Lyra reads its configuration from `$XDG_CONFIG_HOME/lyra/config` (defaulting to `~/.config/lyra/config`). Running `lyra --help` creates the default file if missing:

```ini
# Lyra saves recordings under log_dir/sessions.
log_dir=~/.local/share/lyra
# Request a timestamp at this interval when there is new output (1–60 seconds).
checkpoint_seconds=15

# Choose an RFC 3161 timestamp authority that you and your reviewers trust.
# Its signed timestamp lets a reviewer verify that the recorded data
# existed by the time the authority reports.
# Example endpoint: http://timestamp.digicert.com
# tsa_url=https://your-authority.example/timestamp

# Lyra uses the system CA bundle by default. Set tsa_ca to use your own PEM bundle.
# tsa_ca=/path/to/trusted-tsa-ca.pem

# CLI messages follow your locale by default. Set language to override it.
# language=en

# Set both paths to save an encrypted copy of the terminal output.
# archive_dir=/secondary-volume/lyra
# archive_public_key=/path/to/lyra-recipient.asc
```

### Key Settings
* **`checkpoint_seconds` (`1`–`60`, default `15`):** Interval at which Lyra seals a checkpoint statement and requests a new RFC 3161 timestamp while output is active.
* **`tsa_url` & `tsa_ca`:** Endpoint for your RFC 3161 Timestamp Authority and optional custom PEM trust bundle.
* **`archive_dir` & `archive_public_key`:** When both are set, Lyra writes a GPG-encrypted copy of the unredacted output stream whose SHA-512 ciphertext hash is committed inside `index`.
