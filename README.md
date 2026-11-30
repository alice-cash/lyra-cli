# Recording and disclosing a terminal session

Lyra runs a local command in a Linux pseudo-terminal. Running bash records the shell and its children. Running ssh records the local SSH client’s terminal output. The stream includes echoed commands, terminal control bytes, and output from both stdout and stderr. Input typed with echo disabled stays out of the recording unless an application subsequently prints it.

## Run Lyra

Extract the Linux release archive and add the extracted directory to your
`PATH`. If you build from source, run `dotnet build -c Release` and add the
repository’s `bin/Release/net8.0` directory to `PATH`. Check the executable
with `lyra --version`. Before recording, Lyra checks that it can execute
`sha512sum`, `openssl`, `curl`, `script`, and `setsid` from your `PATH`.

Run `lyra -h` or `lyra --help` for the command list. Add `all` for worked examples.

## Record with timestamps

Set the HTTP or HTTPS endpoint for an RFC 3161 authority you use and the path to its trusted CA certificate or CA bundle. Obtain the trust anchor independently of the session you are verifying. The authority must support SHA-256 imprints and return its signing certificate and any necessary intermediates. Use a service that accepts the expected request volume.

DigiCert documents `http://timestamp.digicert.com` as its RFC 3161 endpoint.
Lyra sends only the timestamp query, which includes a digest and nonce, and
checks the signed response against that query and the trusted CA bundle.
HTTPS also protects the connection and hides the query from network observers.

Run `lyra --help` to create `~/.config/lyra/config` on first use. If you set `XDG_CONFIG_HOME` to an absolute path, Lyra uses `$XDG_CONFIG_HOME/lyra/config`. Uncomment `tsa_url` and enter your authority’s URL before recording.

```ini
log_dir=~/.local/share/lyra
checkpoint_seconds=15
tsa_url=https://your-authority.example/timestamp
# Optional settings (uncomment to enable)
# tsa_ca=/path/to/trusted-tsa-ca.pem
# language=es
# archive_dir=/secondary-volume/lyra
# archive_public_key=/path/to/lyra-recipient.asc
```

Use one unquoted `key=value` per line. Blank lines and whole-line `#` comments are welcome. Paths accept `~/`. Relative certificate and archive paths start at the config file's directory. Relative `log_dir` paths start at the working directory, as before.

Run `lyra bash` to record a shell or `lyra ssh user@host` to record an SSH session.

Lyra prints the private session directory. In an interactive terminal with tmux installed, Lyra starts a private tmux session. The shell uses the upper pane and the bottom row shows the recording state, session ID, and latest successful TSA timestamp. The footer stays out of the transcript. Without tmux, with redirected input or output, or with an unset or dumb terminal type, Lyra records using the full terminal. Exit the recorded command to finalize it.

Roll the mouse wheel up over the shell to browse earlier output. Scroll back to the bottom or press **q** to return live. Programs that request mouse input receive wheel events directly. Press **Shift+Page Up** to scroll back one page, or **Ctrl+B** followed by **[** to enter scrollback at the current line. Use the arrow keys or Page Up and Page Down to browse, then press **q** to return to live output. Recording continues while you browse. These navigation keys and screen redraws stay out of the transcript. Press **Ctrl+B** twice to send a literal Ctrl+B to the command.

Every recording requires `tsa_url`. The system CA bundle is the default for `tsa_ca`. Each setting accepts a per-run environment override with the uppercase key prefixed by `LYRA_`, such as `LYRA_TSA_URL`. Use `LYRA_CONFIG` to select a different config file.

Existing `log_dir` entries still work. If the XDG config file is absent, Lyra also checks `~/.config/lyra/config`. The old `tsa-server` file beside the default config remains a fallback when no endpoint is configured.

## Keep an encrypted output archive

On the offline key-holding machine, export the public certificate for a key with an encryption-capable subkey. Use its verified fingerprint:

```sh
gpg --armor --output lyra-recipient.asc --export "$FINGERPRINT"
```

Transfer the public certificate to the recorder. Set both `archive_public_key` and `archive_dir` in the config file before recording.

GnuPG encrypts the live PTY output stream. The archive directory receives ciphertext at `<session-id>/output.gpg.partial` and Lyra renames it to `output.gpg` when encryption finishes successfully. Keep the private key on the recovery machine. The private working session under log_dir still holds plaintext for selecting and verifying redactions. Choose the export directory as the directory to hand over.

On the recovery machine, decrypt with `gpg --output recovered.bin --decrypt /path/to/output.gpg`. In proof mode the signed final index includes a SHA-512 digest of the ciphertext. Verify it with the export verifier's `--archive` option before recovery.

## Redact and verify

Use `lyra --verify DIRECTORY` for either a session or an export. Lyra detects the evidence layout automatically.

For `--playback`, `--dump`, and `--raw`, pass a directory path or a session ID such as `1796014058-004836600-1752117`. Lyra uses an existing directory in the current working directory first, then looks up a bare ID under `log_dir/sessions`.

Run `lyra --dump SESSION` to inspect the recorded output. Each row starts with its absolute decimal byte offset. The middle has one cell per byte, grouped in eights. Visible ASCII characters appear literally. Spaces (`20`), control bytes, and non-ASCII bytes appear as two hexadecimal digits. The right column shows the ASCII preview.

For example, in a row starting at 64, text beginning in the third cell starts at byte 66. Use `lyra --dump SESSION 66:4` to check those four bytes, then use `66:4:username` as the first argument after the export directory. For scripts, `lyra --raw SESSION 66:4 > excerpt.bin` writes those exact bytes to standard output. Omit the range from either command to read the whole transcript.

Offsets count raw bytes from zero, including carriage returns, escape sequences and each byte of a multibyte character. A terminal may print the same text more than once, including during interactive editing.

```sh
lyra --verify /path/to/session
lyra --redact /path/to/session /path/to/new-export '4093:6:Access token' 9200:11
lyra --verify /path/to/new-export
```

The first range requires a reason. Each later range inherits the most recent reason in command-line order, even if the offsets are out of order. In the example, both ranges use “Access token”. Quote arguments containing spaces. A reason can contain colons, and its text is visible to export recipients. Lyra records each range and its effective reason in `public/redaction.json` and timestamps the export manifest using the configured TSA. The new directory contains public/output.bin with those bytes replaced by asterisks, a witness file that distinguishes hidden bytes from literal asterisks, and the signed proof chain. The export also includes a redacted session.cast, a README and a standalone Python 3 verifier that calls OpenSSL. Share only the export directory. A recipient needs their own trusted CA bundle via `tsa_ca` or `--ca` and can verify offline. The private directory contains the original bytes, salts and playback recording, including any PII that appeared on screen.

## What verification establishes

Lyra requests one timestamp every 15 seconds when new output has arrived. Set `checkpoint_seconds=60` to request one per minute. The valid range is 1–60 whole seconds. An idle interval makes no request. Shutdown immediately seals any pending bytes, followed by the private and public final manifests.

Each interval is divided into 4,096-byte blocks and a possible partial block. Each block gets a Merkle root. Each block starts with an independent random 32-byte seed. Child seeds are HMAC-SHA-256 of the parent seed keyed over the single byte 0 for left or 1 for right. Each leaf uses its derived seed as its salt. A leaf hashes the prefix byte 0, the output byte and its salt with SHA-256. An internal node hashes prefix byte 1 followed by its two child hashes. The checkpoint commits to the SHA-256 digest of the ordered block roots, a random session ID, the checkpoint number, cumulative byte length and the SHA-512 digest of the previous timestamp response. Lyra checks each RFC 3161 response against its request and trusted CA before proceeding. External requests contain a message imprint and nonce.

At exit, Lyra timestamps private/end-of-session.sha512, which lists the original session files. It also timestamps public/final.sha512, which authenticates the final checkpoint count, length, chain tip and a blinded commitment to that private manifest. This allows recipients to verify completion without receiving a guessable checksum of the original transcript. An empty session has a signed final index with zero checkpoints. A visible subtree carries one seed. A hidden subtree carries only its original Merkle hash. The witness stores nodes in preorder using tag 1 followed by a 32-byte seed, tag 0 followed by a 32-byte hash, or tag 2 followed by the two child records. Positions and lengths remain visible.

The timestamps establish that the committed data existed by the authority’s recorded times. Operator identity, the remote machine’s identity and the truthfulness of displayed output require separate evidence. For new recordings the signed index authenticates the output timing and window sizes used to reconstruct the redacted playback. Per-block proofs and selective disclosure cover raw output.bin.

Proof mode stores one 32-byte private seed per block and requests timestamps in the background. Verification and redaction require the compact evidence format (`lyra-final-v4`). A slow authority can delay a receipt beyond the requested interval. Large outputs can therefore be slow and space-intensive. If a checkpoint fails, Lyra reports the error, continues recording locally, and exits unsuccessfully without a completed proof. Earlier signed checkpoints remain in public/blocks/.

## Stop a recording gracefully

Send SIGTERM to the Lyra recorder process to end an active session. Lyra also handles SIGHUP, SIGINT and SIGQUIT. The first signal requests termination of the recorded command. Lyra drains the PTY, closes the encrypted archive when configured, and finishes the remaining checkpoint and final timestamps. Signals received during finalization leave signing in progress. Interactive Ctrl+C inside the PTY retains the recorded application's normal behavior.

Wait for Lyra to exit before copying the session. A handled signal yields exit status 128 plus the signal number. A finalization error yields status 1. For proof-mode recordings, use `--verify` to confirm completion. A service manager's stop timeout must allow for the remaining timestamp requests. SIGKILL, power loss and an unavailable timestamp authority can leave an incomplete session.

## Language

Lyra uses your locale for CLI messages. English is the fallback. Spanish regional locales such as es-MX use the Spanish translation. Set LYRA_LANGUAGE for a single invocation to change Lyra's messages without changing the locale of the recorded program:

```sh
LYRA_LANGUAGE=es lyra bash
```

New proof sessions include the README in the recording language. Later exports preserve the signed README, and the standalone verifier uses the recipient's language for its own messages. Command names, byte offsets and proof formats are shared across languages.

The C# message catalogs are in Localization/Messages.resx and Localization/Messages.es.resx. To add a language, copy the English catalog to Messages.<culture>.resx, translate the values and preserve numbered placeholders such as {0}.

The standalone verifier uses Python’s `gettext`. Edit translations in `bundle/locale/<language>/LC_MESSAGES/verify.po`. After changing English messages in `bundle/verify.py`, refresh the Spanish catalog with GNU gettext.

```sh
xgettext --keyword=_ --no-location -o /tmp/lyra-verify.pot bundle/verify.py
msgmerge --update --backup=none bundle/locale/es/LC_MESSAGES/verify.po /tmp/lyra-verify.pot
```

After translating, run `python3 bundle/locale/compile.py` from the repository root. It uses `msgfmt` to check format placeholders and embed the compiled catalogs in `verify.py`. Recipients need only Python 3 and OpenSSL.

## Session files

Each local session stores original output, playback, salts, command details and the private manifest in `private/`. The signed index, timing and verification tools live in `public/`, with checkpoint statements and receipts in `public/blocks/`. Use the redaction command to create the shareable export. Exports contain only public/, with checkpoint files in public/blocks/, the verifier and playback directly in public/, and a copy of the CA bundle and final receipt certificates.

Run `python3 /path/to/session/public/verify.py` to verify a local session from any working directory. The script locates the session relative to itself and uses `--ca`, `LYRA_TSA_CA`, the reviewer’s `tsa_ca` setting, or the system CA bundle, in that order. An export's verifier also defaults to its own directory. For sessions created before this change, use `lyra --verify /path/to/session` or pass the session path to the current `bundle/verify.py`.

## Redact during playback

Run `lyra --playback SESSION [NEW_DIRECTORY]` in a terminal. Without an export
directory, Lyra creates a timestamped sibling directory. Use Up and Down to move
a line, Page Up and Page Down to move a screen, Home and End to jump to the
beginning or end, and Left and Right to move one character. Space plays or pauses
using recorded output timing. The viewer displays the transcript with control
characters represented as dots. Press `V` to toggle Unicode control glyphs:
complete terminal escape sequences collapse to `◇`, backspace and DEL appear as
`⌫`, and other C0 characters use control-picture symbols. A standalone Escape
character appears as `␛`. Press `/` to enter a search; Enter with an empty query
repeats the last search. Use `n` and `N` to repeat forward and backward.

The interactive viewer is implemented in C#. Lyra still includes Python for
standalone export verification and asciicast generation.

Press R to enter redaction mode. Space marks alternating start and end
boundaries; each completed range toggles the highlighted bytes, so overlapping
an existing range removes that portion. Repeat pairs as needed. U undoes the
last pair. The cursor marks a boundary before the current character, so move
past the last character to include it. Press Esc to finish selection and enter
the reason. Leave the reason blank or press Esc to cancel. Q exits playback.
The reason is included in the export, so keep private text out of it. A reason
entered on a later playback applies to newly added ranges; already-exported
ranges retain their reason, and exports record each range's reason separately.

Playback redaction ranges are also saved locally under Lyra's user data, keyed
to the session path and signed identity. They reappear on the next playback and
can be toggled off. This editable state is kept outside the signed session; the
original transcript and evidence files remain unchanged. When the cursor is over
a saved range, the viewer shows its last successfully exported reason beside
the redaction count.

Lyra saves the stated reason, byte ranges, and the recorder’s UTC export date in `redaction.json` and timestamps
`redaction.sha512`, which covers the complete export. The original session stays
in place. Use `lyra --verify NEW_DIRECTORY` to check the export and its
redaction timestamp.

The original checkpoint receipts establish when the original byte commitments existed. Verification checks every byte position against those commitments. It checks visible byte values directly and uses the original leaf commitments for hidden byte values. The redaction receipt separately timestamps the export and its stated reason. The date written by Lyra comes from the recorder clock.

## License

Lyra is licensed under the [GNU General Public License version 3](LICENSE) (GPL-3.0-only).

## AI-assisted development

Lyra is developed with AI assistance. Contributions are reviewed and tested before they’re committed. Repository-specific guidance for coding agents is in [AGENTS.md](AGENTS.md).
