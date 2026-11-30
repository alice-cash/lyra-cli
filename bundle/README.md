# Verifying This Terminal Recording

This directory is a **Lyra disclosure package**. Redacted byte ranges have been replaced with literal asterisks (`*`) in `output.bin` and its asciicast v2 playback (`session.cast`), while `witness.bin` cryptographically distinguishes redacted bytes from genuine asterisks.

> **Disclosure Notice:** Visible output, redaction lengths, total session size, and event timing remain visible in this package. Review the entire playback before distributing.

---

## 1. Full Verification (`verify.py`)

Use an **independently obtained, trusted TSA CA bundle** (`--ca`) and a reviewed copy of `verify.py` from the Lyra repository (or diff the bundled copy against a trusted copy before running). Only **Python 3** and **OpenSSL** are required.

From inside this directory, run:

```sh
python3 -I /trusted/path/verify.py . --ca /trusted/tsa-ca.pem
```

This single command:
* Verifies every RFC 3161 timestamp response (`.tsr`) against your CA bundle.
* Recalculates the salted byte commitments using `output.bin` and `witness.bin`.
* Confirms checkpoint ordering, chaining, and full byte coverage in `blocks/`.
* Rebuilds `session.cast` from the disclosed bytes and timing data to confirm they match.

Once verified, you can replay the session with:

```sh
asciinema play session.cast
```

---

## 2. Manual Verification with Standard Unix Tools

You can also validate the manifests and timestamp tokens directly from the export's `public/` directory using `openssl` and `sha512sum`:

```sh
ca=/trusted/tsa-ca.pem

# 1. Verify the redaction manifest and export integrity
openssl ts -verify -data redaction.sha512 -in redaction.sha512.tsr -CAfile "\$ca" &&
  sha512sum --check --strict redaction.sha512
```

Look for `Verification: OK`, `output.bin: OK`, and a zero exit status. Modifying even a single byte in `output.bin`, `session.cast`, `witness.bin`, or the redaction record will cause this check to fail.

```sh
# 2. Verify the original final manifest and all rolling checkpoint receipts
(
  set -e
  openssl ts -verify -data final.sha512 -in final.sha512.tsr -CAfile "\$ca"
  sha512sum --check --strict final.sha512
  for receipt in blocks/block-*.tsr; do
    [ -f "\$receipt" ] || continue
    openssl ts -verify -data "\${receipt%.tsr}" -in "receipt" -CAfile "ca"
  done
)
```

> **Note:** Standard `sha512sum` and `openssl ts` commands verify the signed manifests, whereas `verify.py` performs the deeper Merkle commitment math binding `output.bin` and `witness.bin` back to the original checkpoint statements.

---

## 3. Encrypted Full-Session Archive (Optional)

If the operator supplied an encrypted full backup (`output.gpg`) separately, pass `--archive` to verify its ciphertext against the signed index:

```sh
python3 -I /trusted/path/verify.py . --ca /trusted/tsa-ca.pem --archive /path/to/output.gpg
```

On the recovery machine holding the offline private key, decrypt the full stream with:

```sh
gpg --output recovered.bin --decrypt /path/to/output.gpg
```

*(Note: `recovered.bin` restores all recorded terminal output, including redacted bytes. Echo-disabled input—such as typed passwords—is never captured.)*

---

## Package Contents & Trust Boundaries

* **`output.bin` & `session.cast`:** Disclosed terminal output (with `*` placeholders) and asciicast v2 replay file.
* **`witness.bin`:** Salt/commitment witness data proving whether each `*` in `output.bin` was redacted or genuine.
* **`blocks/block-*.tsr`:** Rolling checkpoint statements and RFC 3161 timestamp receipts.
* **`final.sha512` & `redaction.sha512`:** Signed manifests for the original recording and the redacted export.
* **`tsa-ca.pem` & `tsa-certificates.pem`:** Reference copies of the trust bundle and certificate chain seen at export time (always pin your own trusted CA file when verifying).

**What this proves:** A valid timestamp establishes that the committed data existed no later than the time attested by the TSA. Operator identity and the truthfulness of whatever appeared on screen require separate evidence.
