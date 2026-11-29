# Verifying this terminal recording

This directory is the disclosure package. The selected output bytes are replaced with asterisks in output.bin and its asciicast v2 playback, session.cast. The witness distinguishes redacted bytes from genuine asterisks. Visible output, redaction lengths, session size and timing are disclosed. Review the whole playback before distribution.

Use an independently obtained, trusted TSA CA certificate or CA bundle. Use a reviewed copy of verify.py from Lyra's bundle directory or compare it with the included copy before running it. Python 3 and the OpenSSL executable are sufficient. From this directory run:

```sh
python3 -I /trusted/path/verify.py . --ca /trusted/tsa-ca.pem
```

This checks each RFC 3161 response, recalculates the salted byte commitments, checks checkpoint order and completeness, and reproduces session.cast from the disclosed bytes. After verification you can play the cast with asciinema. Older v1 recordings export with synthetic zero-time playback and an 80×24 starting size because their proofs contain no public timing data.

## Verify the export with standard tools

Run these commands from the export’s `public/` directory. Use a TSA CA bundle
you obtained independently and trust. The included PEM files can help identify
the certificates used during export.

```sh
ca=/trusted/tsa-ca.pem
openssl ts -verify -data redaction.sha512 -in redaction.sha512.tsr -CAfile "$ca" &&
  sha512sum --check --strict redaction.sha512
```

Check for `Verification: OK`, `output.bin: OK`, and a zero exit status. Even
a one-byte edit to `output.bin` fails the checksum. The same check covers
the playback, witness, redaction record, and every other file listed in the
manifest. Editing the manifest invalidates its timestamp. This check applies
to exports with a redaction receipt and establishes integrity since export.

Verify the signatures on the original final manifest and checkpoint statements
with the same CA bundle:

```sh
(
  set -e
  openssl ts -verify -data final.sha512 -in final.sha512.tsr -CAfile "$ca"
  sha512sum --check --strict final.sha512
  for receipt in blocks/block-*.tsr; do
    [ -f "$receipt" ] || continue
    openssl ts -verify -data "${receipt%.tsr}" -in "$receipt" -CAfile "$ca"
  done
)
```

These commands authenticate the original statements. Connecting each disclosed
byte to those original statements also requires recomputing Lyra’s Merkle
commitments from `output.bin` and `witness.bin`, checking checkpoint order and
coverage, and comparing the rebuilt playback. A reviewed copy of the verifier
from the repository can perform those checks independently of the bundled copy.

When the operator supplies the encrypted archive separately, add `--archive /path/to/output.gpg` to the Python verification command to check its ciphertext against the signed index. On the recovery machine holding the offline private key, use `gpg --output recovered.bin --decrypt /path/to/output.gpg`. The recovered stream includes all recorded terminal output, including bytes withheld from this package. Echo-disabled input is outside the capture.

A timestamp establishes that the committed data existed by the stated time. Operator identity and the provenance of what appeared on screen need separate evidence.

The blocks/ directory contains checkpoint statements and receipts. tsa-ca.pem records the trust bundle used at export, and tsa-certificates.pem contains certificates from the original final receipt.
