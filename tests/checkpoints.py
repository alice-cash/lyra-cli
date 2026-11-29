"""Exercise interval timestamps, idle ticks, the final flush and cross-checkpoint redaction."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from signals import CLI, authority

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    authority(root)
    env = {k: v for k, v in os.environ.items() if not k.startswith("LYRA_")}
    env.update(HOME=tmp, PATH=f"{tmp}:{env['PATH']}", LYRA_LANGUAGE="en", GATE_SUFFIX="unused",
               TEST_TSA=str(root / "tsa.cnf"), LYRA_TSA_CA=str(root / "ca.pem"),
               LYRA_TSA_URL="https://test.invalid", LYRA_CHECKPOINT_SECONDS="1")
    release = root / "continue"
    secret = "LYRA_TEST_SECRET_7348"
    prefix = b"x" * 8192 + b"before:"
    suffix = b":after"
    command = """
import os, sys, time
from pathlib import Path
secret = sys.argv[2].encode()
os.write(1, b'x' * 8192 + b'before:' + secret[:1])
for _ in range(1000):
    if Path(sys.argv[1]).exists():
        break
    time.sleep(.01)
os.write(1, secret[1:] + b':after')
"""
    with subprocess.Popen([CLI, "--prove", sys.executable, "-c", command, release, secret],
                          env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.PIPE, text=True) as proc:
        session = Path(proc.stderr.readline().strip().split("[lyra] session ", 1)[1])
        proof = session / "public/blocks"
        deadline = time.monotonic() + 8
        while not (proof / "block-00000001.tsr").exists():
            assert proc.poll() is None and time.monotonic() < deadline
            time.sleep(.02)
        time.sleep(1.2)
        assert len(list(proof.glob("*.tsr"))) == 1
        release.touch()
        assert proc.wait(timeout=10) == 0, proc.stderr.read()

    assert (proof / "block-00000001").read_text().splitlines()[3] == "8200"
    original = (session / "private/output.bin").read_bytes()
    assert original == prefix + secret.encode() + suffix
    assert int((proof / "block-00000002").read_text().splitlines()[3]) == len(original)
    assert len(list(proof.glob("block-*.tsr"))) == 2
    export = root / "export"
    offset = original.index(secret.encode())
    subprocess.run([CLI, "--redact", session, export, f"{offset}:{len(secret)}"],
                   env=env, check=True, capture_output=True)
    public = export / "public"
    expected = prefix + b"*" * len(secret) + suffix
    assert (public / "output.bin").read_bytes() == expected
    events = [json.loads(line) for line in (public / "session.cast").read_text().splitlines()[1:]]
    playback = "".join(data for _, kind, data in events if kind == "o")
    assert secret not in playback
    assert playback == expected.decode()
    for path in export.rglob("*"):
        if path.is_file():
            assert secret.encode() not in path.read_bytes(), f"Secret leaked in {path.relative_to(export)}"
    assert (session / "private/salts.bin").stat().st_size == 4 * 32
    assert (public / "witness.bin").stat().st_size < 1024
    subprocess.run([sys.executable, "-I", export / "public/verify.py", export, "--ca", root / "ca.pem"],
                   env=env, check=True, capture_output=True)

    output = public / "output.bin"
    content = output.read_bytes()
    for offset in (62, len(content) - 1):
        altered = bytearray(content)
        altered[offset] ^= 32
        output.write_bytes(altered)
        for verifier in ([CLI, "--verify-export", export],
                         [sys.executable, "-I", public / "verify.py", export, "--ca", root / "ca.pem"]):
            result = subprocess.run(verifier, env=env, capture_output=True, text=True, timeout=15)
            assert result.returncode == 1 and f"offset {offset} (zero-based)" in result.stderr, result.stderr

print("Verified batching, final flush, cross-checkpoint redaction, and absence of the secret throughout the export.")
