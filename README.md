<p align="center">
  <img src="docs/assets/lyra-mascot.png" alt="Lyra Mascot" width="220" />
</p>

# Lyra

> **Exact terminal mimicry with cryptographic proof.**

Named after the [lyrebird](https://wikipedia.org)—a master mimic capable of reproducing any sound it hears with uncanny precision—**Lyra** captures and replays Linux terminal sessions byte-for-byte.

You can redact sensitive text and share a copy that others can independently verify. Signed RFC 3161 timestamps prove *when* the recorded bytes were known to exist, though they do not establish who ran the command or whether its output was truthful.

---

## Quickstart

### 1. Install
* **Prebuilt release:** Extract the Linux release archive and add its directory to your `PATH`.
* **Build from source:** Requires the **.NET 8 SDK**:
  ```bash
  dotnet build -c Release
  export PATH="PWD/bin/Release/net8.0:PATH"
  ```

### 2. Runtime Dependencies
* **Required for recording:** `sha512sum`, `openssl`, `curl`, `script`, and `setsid`
* **Optional (interactive status bar):** `tmux`, `tee`, and `/bin/bash`
* **Offline verification (for recipients):** Python 3, `openssl`, and a trusted CA bundle

### 3. Configure a Timestamp Authority (TSA)
Run `lyra --help` once to generate `~/.config/lyra/config`. Open the file, uncomment `tsa_url`, and set it to your RFC 3161 timestamp authority:

```ini
tsa_url=https://your-authority.example/timestamp
# Optional: set a trusted PEM bundle if your TSA uses a private CA
# tsa_ca=/path/to/ca-bundle.pem
```

---

## Usage

### Record a Session
Prefix any command with `lyra` to record a local shell or remote session:

```bash
lyra bash
lyra ssh user@host
```

Lyra prints the session directory path when starting. When you exit the shell, wait for Lyra to seal the recording and print the exit code and session ID. Confirm the recording is intact:

```bash
lyra --verify /path/to/session
```

### Review & Redact Interactively
Open a recorded session in the playback viewer and specify an output directory for the redacted export:

```bash
lyra --playback /path/to/session ./redacted-export
```

**Viewer controls:**
* **`R`:** Enter redaction mode. Move the cursor to the start of a secret and press `Space`, then move just past the end and press `Space` again (overlapping ranges toggle highlights off).
* **`Esc`:** Finish selecting ranges and enter a redaction reason (recipients can inspect this reason). Leave blank or press `Esc` again to cancel.
* **`/` / `n` / `N`:** Search forward, repeat forward, and repeat backward (empty query repeats the last search).
* **Glyph mode:** Complete terminal escape sequences render as `◇`; backspaces render as `⌫`.

### Inspect Bytes & Redact via CLI
You can also inspect raw byte offsets (zero-indexed, decimal) and redact non-interactively:

```bash
# Inspect 16 bytes starting at offset 64
lyra --dump /path/to/session 64:16
lyra --raw /path/to/session 64:16 > excerpt.bin

# Redact byte ranges (subsequent ranges inherit the preceding reason unless overridden)
lyra --redact /path/to/session ./redacted-export '64:4:API key' 90:8
```

### Verify & Share
Verify the exported copy before sharing:

```bash
lyra --verify ./redacted-export
```

> **Note:** Share **only** the exported directory (`./redacted-export`). The original session directory still contains the unredacted transcript. Recipients can verify the export offline using the bundled Python 3 verifier, OpenSSL, and a trusted CA bundle.

See [How Verification Works](docs/verification.md) for details on rolling 15-second Merkle checkpoints, hash chaining, verifiable redactions, and configuration options.

Run `lyra --help all` for the full command reference.

---

## License & Credits

* **Code License:** GNU General Public License v3.0 only (`GPL-3.0-only`)
* **Mascot (`docs/assets/lyra-mascot.png`):** Adapted from *Lyre Bird* by Samuel Sidney (*The Three Colonies of Australia*, 1853, p. 302) via [Wikimedia Commons](https://wikimedia.org). Public Domain.

Lyra is developed with AI assistance. Contributions are reviewed and tested before they’re committed. Repository-specific guidance for coding agents is in [AGENTS.md](AGENTS.md).
