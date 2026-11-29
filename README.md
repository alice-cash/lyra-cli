# Recording and disclosing a terminal session

Lyra runs a local command in a Linux pseudo-terminal. Running bash records the shell and its children. Running ssh records the local SSH client’s terminal output. The stream includes echoed commands, terminal control bytes, and output from both stdout and stderr. Input typed with echo disabled stays out of the recording unless an application subsequently prints it.

## Record with timestamps

Set the HTTPS endpoint for an RFC 3161 authority you use and the path to its trusted CA certificate or CA bundle. Obtain the trust anchor independently of the session you are verifying. The authority must support SHA-256 imprints and return its signing certificate and any necessary intermediates. Use a service that accepts the expected request volume.

From the repository root, substitute your endpoint and certificate path, then run:

```sh
export LYRA_TSA_URL='https://your-authority.example/timestamp'
export LYRA_TSA_CA='/path/to/trusted-tsa-ca.pem'
dotnet run --project lyra.csproj -- --prove bash
# Or use --prove ssh user@host
```

Lyra prints the private session directory. Exit the recorded command to finalize it. With LYRA_TSA_URL set, a plain command uses the same proof mode. Without the endpoint, a plain command creates the original local recording. Explicit --prove requires the authority configuration.

## Keep an encrypted output archive

On the offline key-holding machine, export the public certificate for a key with an encryption-capable subkey. Use its verified fingerprint:

```sh
gpg --armor --output lyra-recipient.asc --export "$FINGERPRINT"
```

Transfer the public certificate to the recorder. Set these variables alongside the TSA settings before starting the command:

```sh
export LYRA_ARCHIVE_PUBLIC_KEY=/path/to/lyra-recipient.asc
export LYRA_ARCHIVE_DIR=/secondary-volume/lyra
dotnet run --project lyra.csproj -- --prove ssh user@host
```

GnuPG encrypts the live PTY output stream. The archive directory receives ciphertext at `<session-id>/output.gpg.partial` and Lyra renames it to `output.gpg` when encryption finishes successfully. Keep the private key on the recovery machine. The private working session under log_dir still holds plaintext for selecting and verifying redactions. Choose the export directory as the directory to hand over.

On the recovery machine, decrypt with `gpg --output recovered.bin --decrypt /path/to/output.gpg`. In proof mode the signed final index includes a SHA-512 digest of the ciphertext. Verify it with the export verifier's `--archive` option before recovery.

## Redact and verify

Use the private output.bin to select ranges. For example, inspect offsets locally with `hexdump -C /path/to/session/output.bin`. Offsets count raw bytes from zero, including carriage returns, escape sequences and each byte of a multibyte character. A terminal may print the same text more than once, including during interactive editing.

```sh
dotnet run --project lyra.csproj -- --verify /path/to/session
dotnet run --project lyra.csproj -- --redact /path/to/session /path/to/new-export 4093:6 9200:11
dotnet run --project lyra.csproj -- --verify-export /path/to/new-export
```

Each argument is a decimal offset and byte count. The example hides six bytes starting at offset 4093 and eleven bytes later in the stream. The new directory contains output.bin with those bytes replaced by asterisks, a witness file that distinguishes hidden bytes from literal asterisks, and the signed proof chain. The export also includes a redacted session.cast, a README and a standalone Python 3 verifier that calls OpenSSL. Omit the byte ranges to create a full disclosure. Share only the export directory. A recipient needs their own trusted CA bundle via LYRA_TSA_CA and can verify offline. The private directory contains the original bytes, salts and playback recording, including any PII that appeared on screen.

## What verification establishes

Lyra requests one timestamp every 15 seconds when new output has arrived. Set `LYRA_CHECKPOINT_SECONDS=60` to request one per minute. The valid range is 1–60 whole seconds. An idle interval makes no request. Shutdown immediately seals any pending bytes, followed by the private and public final manifests.

Each interval is divided into 4,096-byte blocks and a possible partial block. Each block gets a Merkle root. Every byte has an independent random 32-byte secret salt. A leaf hashes the prefix byte 0, the output byte and its salt with SHA-256. An internal node hashes prefix byte 1 followed by its two child hashes. The checkpoint commits to the SHA-256 digest of the ordered block roots, a random session ID, the checkpoint number, cumulative byte length and the SHA-512 digest of the previous timestamp response. Lyra checks each RFC 3161 response against its request and trusted CA before proceeding. External requests contain a message imprint and nonce.

At exit, Lyra timestamps truth/end-of-session.sha512, which lists the original session files. It also timestamps proof/final.sha512, which authenticates the final checkpoint count, length, chain tip and a blinded commitment to that private manifest. This allows recipients to verify completion without receiving a guessable checksum of the original transcript. An empty session has a signed final index with zero checkpoints. A disclosed byte carries its salt. A hidden byte carries only its leaf hash. Positions and lengths remain visible.

The timestamps establish that the committed data existed by the authority’s recorded times. Operator identity, the remote machine’s identity and the truthfulness of displayed output require separate evidence. For new recordings the signed index authenticates the output timing and window sizes used to reconstruct the redacted playback. Per-block proofs and selective disclosure cover raw output.bin.

Proof mode stores 32 bytes of private salt per output byte and requests timestamps in the background. A slow authority can delay a receipt beyond the requested interval. Large outputs can therefore be slow and space-intensive. If a checkpoint fails, Lyra reports the error, continues recording locally, and exits unsuccessfully without a completed proof. Earlier signed checkpoints remain in the private directory.

## Stop a recording gracefully

Send SIGTERM to the Lyra recorder process to end an active session. Lyra also handles SIGHUP, SIGINT and SIGQUIT. The first signal requests termination of the recorded command. Lyra drains the PTY, closes the encrypted archive when configured, and finishes the remaining checkpoint and final timestamps. Signals received during finalization leave signing in progress. Interactive Ctrl+C inside the PTY retains the recorded application's normal behavior.

Wait for Lyra to exit before copying the session. A handled signal yields exit status 128 plus the signal number. A finalization error yields status 1. For proof-mode recordings, use `--verify` to confirm completion. A service manager's stop timeout must allow for the remaining timestamp requests. SIGKILL, power loss and an unavailable timestamp authority can leave an incomplete session.

## Language

Lyra uses your locale for CLI messages. English is the fallback. Spanish regional locales such as es-MX use the Spanish translation. Set LYRA_LANGUAGE for a single invocation to change Lyra's messages without changing the locale of the recorded program:

```sh
LYRA_LANGUAGE=es dotnet run --project lyra.csproj -- --check
```

New proof sessions include the README in the recording language. Later exports preserve the signed README, and the standalone verifier uses the recipient's language for its own messages. Command names, byte offsets and proof formats are shared across languages.

The C# message catalogs are in Localization/Messages.resx and Localization/Messages.es.resx. To add a language, copy the English catalog to Messages.<culture>.resx, translate the values and preserve numbered placeholders such as {0}. The standalone verifier carries its own message catalog so it can run independently.
