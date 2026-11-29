# Verifying this terminal recording

This directory is the disclosure package. The selected output bytes are replaced with asterisks in output.bin and its asciicast v2 playback, session.cast. The witness distinguishes redacted bytes from genuine asterisks. Visible output, redaction lengths, session size and timing are disclosed. Review the whole playback before distribution.

Use an independently obtained, trusted TSA CA certificate or CA bundle. Use a reviewed copy of verify.py from Lyra's lyra/bundle directory or compare it with the included copy before running it. Python 3 and the OpenSSL executable are sufficient. From this directory run:

```sh
python3 -I /trusted/path/verify.py . --ca /trusted/tsa-ca.pem
```

This checks each RFC 3161 response, recalculates the salted byte commitments, checks checkpoint order and completeness, and reproduces session.cast from the disclosed bytes. After verification you can play the cast with asciinema. Older v1 recordings export with synthetic zero-time playback and an 80×24 starting size because their proofs contain no public timing data.

To inspect the final timestamp and verify the final index directly:

```sh
(cd proof && openssl ts -verify -data final.sha512 -in final.sha512.tsr -CAfile /trusted/tsa-ca.pem && sha512sum -c final.sha512)
openssl ts -reply -in proof/final.sha512.tsr -text
```

When the operator supplies the encrypted archive separately, add `--archive /path/to/output.gpg` to the Python verification command to check its ciphertext against the signed index. On the recovery machine holding the offline private key, use `gpg --output recovered.bin --decrypt /path/to/output.gpg`. The recovered stream includes all recorded terminal output, including bytes withheld from this package. Echo-disabled input is outside the capture.

A timestamp establishes that the committed data existed by the stated time. Operator identity and the provenance of what appeared on screen need separate evidence.
