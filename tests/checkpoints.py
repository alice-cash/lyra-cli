"""Exercise interval timestamps, idle ticks, the final flush and cross-checkpoint redaction."""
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
    command = """
import os, sys, time
from pathlib import Path
os.write(1, b'x' * 8200)
for _ in range(1000):
    if Path(sys.argv[1]).exists():
        break
    time.sleep(.01)
os.write(1, b'end')
"""
    with subprocess.Popen([CLI, "--prove", sys.executable, "-c", command, release],
                          env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True) as proc:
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
    assert (proof / "block-00000002").read_text().splitlines()[3] == "8203"
    assert len(list(proof.glob("block-*.tsr"))) == 2
    export = root / "export"
    subprocess.run([CLI, "--redact", session, export, "8199:2"], env=env, check=True, capture_output=True)
    public = export / "public"
    assert (public / "output.bin").read_bytes() == b"x" * 8199 + b"**nd"
    assert (session / "private/salts.bin").stat().st_size == 4 * 32
    assert (public / "witness.bin").stat().st_size < 1024
    subprocess.run([sys.executable, "-I", export / "public/verify.py", export, "--ca", root / "ca.pem"],
                   env=env, check=True, capture_output=True)

    output = public / "output.bin"
    content = output.read_bytes()
    for offset in (62, 8202):
        altered = bytearray(content)
        altered[offset] ^= 32
        output.write_bytes(altered)
        for verifier in ([CLI, "--verify-export", export],
                         [sys.executable, "-I", public / "verify.py", export, "--ca", root / "ca.pem"]):
            result = subprocess.run(verifier, env=env, capture_output=True, text=True, timeout=15)
            assert result.returncode == 1 and f"offset {offset} (zero-based)" in result.stderr, result.stderr

print("Verified batching, idle intervals, final flush and cross-checkpoint redaction.")
