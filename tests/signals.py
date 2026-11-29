"""Linux integration test. Build lyra in Release, then run python3 lyra/tests/signals.py."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

CLI = Path(__file__).resolve().parents[1] / "bin/Release/net8.0/lyra"

# Stand in for the TSA transport. The requests, signatures and verification are real.
TRANSPORT = """#!/usr/bin/env python3
import os
from pathlib import Path
import sys
import time
args = sys.argv
response = args[args.index('--output') + 1]
query = args[args.index('--data-binary') + 1][1:]
if response.endswith(os.environ['GATE_SUFFIX']):
    gate = Path(os.environ['GATE'])
    gate.touch()
    for _ in range(1000):
        if not gate.exists():
            break
        time.sleep(.01)
os.execlp('openssl', 'openssl', 'ts', '-reply', '-config', os.environ['TEST_TSA'],
          '-queryfile', query, '-out', response)
"""


def authority(directory):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=directory, check=True, capture_output=True)

    openssl("req", "-new", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test CA",
            "-days", "2", "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE")
    openssl("req", "-new", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test TSA",
            "-keyout", "tsa.key", "-out", "tsa.csr")
    (directory / "extensions").write_text("basicConstraints=critical,CA:FALSE\n"
                                          "keyUsage=critical,digitalSignature\nextendedKeyUsage=critical,timeStamping\n")
    openssl("x509", "-req", "-in", "tsa.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "2", "-extfile", "extensions", "-out", "tsa.pem")
    (directory / "serial").write_text("01\n")
    (directory / "tsa.cnf").write_text(
        f"[tsa]\ndefault_tsa=test\n[test]\nserial={directory}/serial\nsigner_cert={directory}/tsa.pem\n"
        f"signer_key={directory}/tsa.key\ncerts={directory}/ca.pem\nsigner_digest=sha256\n"
        "default_policy=1.2.3.4\ndigests=sha256\ness_cert_id_alg=sha256\n")
    transport = directory / "curl"
    transport.write_text(TRANSPORT)
    transport.chmod(0o700)


def exercise(directory, sig, live):
    gate = directory / "gate"
    suffix = "block-00000001.pending" if live else "final.sha512.pending"
    env = {k: v for k, v in os.environ.items() if not k.startswith("LYRA_")}
    env.update(LYRA_CHECKPOINT_SECONDS="1", LYRA_LANGUAGE="en", HOME=str(directory), PATH=f"{directory}:{env['PATH']}", GATE=str(gate), GATE_SUFFIX=suffix,
               LYRA_TSA_CA=str(directory / "ca.pem"), TEST_TSA=str(directory / "tsa.cnf"),
               LYRA_TSA_URL="https://test.invalid")
    size = 4097 if live else 17
    command = f"import os,time; os.write(1,b'x'*{size}); time.sleep({30 if live else 0})"
    proc = subprocess.Popen([CLI, "--prove", sys.executable, "-c", command], env=env,
                            start_new_session=True, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                            stderr=subprocess.PIPE, text=True)
    try:
        session = Path(proc.stderr.readline().strip().split("[lyra] session ", 1)[1])
        deadline = time.monotonic() + 10
        while not gate.exists():
            if proc.poll() is not None or time.monotonic() >= deadline:
                raise RuntimeError("Recorder did not reach " + suffix)
            time.sleep(.01)
        proc.send_signal(sig)
        time.sleep(.1)
        os.killpg(proc.pid, signal.SIGHUP)
        time.sleep(.1)
        gate.unlink()
        assert proc.wait(timeout=10) == 128 + sig, proc.stderr.read()
        subprocess.run([CLI, "--verify", session], env=env, check=True, capture_output=True)
        assert (session / "private/output.bin").read_bytes() == b"x" * size
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        proc.stderr.close()


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        authority(root)
        for termination in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM):
            exercise(root, termination, live=True)
            exercise(root, termination, live=False)
    print("Verified all four signals during capture and final signing.")
