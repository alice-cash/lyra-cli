"""Exercise interval timestamps, idle ticks, the final flush and cross-checkpoint redaction."""
import hashlib
import json
import os
import shutil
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
               LYRA_TSA_URL="http://test.invalid", LYRA_CHECKPOINT_SECONDS="1")
    env["XDG_CONFIG_HOME"] = str(root / "config")
    settings = root / "config/lyra/tsa-server"
    settings.parent.mkdir(parents=True)
    settings.write_text("invalid-endpoint\n")
    config = root / "lyra.conf"
    config.write_text("log_dir=~/recordings\n")
    env["LYRA_CONFIG"] = str(config)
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
    with subprocess.Popen([CLI, sys.executable, "-c", command, release, secret],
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
    subprocess.run([CLI, "--redact", session, export, f"{offset}:{len(secret)}:test credential"],
                   env=env, check=True, capture_output=True)
    result = subprocess.run([CLI, "--raw", session], env=env, check=True, capture_output=True)
    assert result.stdout == original
    result = subprocess.run([CLI, "--raw", session.name, f"{offset}:{len(secret)}"], env=env, check=True, capture_output=True)
    assert result.stdout == secret.encode()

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

    for target, message in ((session, "Verified session evidence"), (session / "public", "Verified session evidence"),
                            (export, "Verified redacted export"), (public, "Verified redacted export")):
        result = subprocess.run([CLI, "--verify", target], env=env, check=True, capture_output=True, text=True)
        assert message in result.stdout

    # Authenticate each retired index shape so rejection reaches the format check.
    retired = root / "retired"
    shutil.copytree(session, retired)
    index = retired / "public/index"
    fields = index.read_text().splitlines()
    manifest = retired / "public/final.sha512"
    query = root / "retired.tsq"
    verifier = Path(__file__).resolve().parents[1] / "bundle/verify.py"
    for version, count in ((1, 6), (2, 10), (3, 10)):
        index.write_text("\n".join([f"lyra-final-v{version}", *fields[1:count]]) + "\n")
        manifest.write_text(f"{hashlib.sha512(index.read_bytes()).hexdigest()}  index\n")
        subprocess.run(["openssl", "ts", "-query", "-data", manifest, "-sha256", "-cert", "-out", query],
                       check=True, capture_output=True)
        subprocess.run(["openssl", "ts", "-reply", "-config", root / "tsa.cnf", "-queryfile", query,
                        "-out", retired / "public/final.sha512.tsr"], check=True, capture_output=True)
        for args, message in (([CLI, "--verify", retired], "Invalid proof index"),
                              ([sys.executable, "-I", verifier, retired, "--ca", root / "ca.pem"], "Unknown proof index")):
            result = subprocess.run(args, env=env, capture_output=True, text=True)
            assert result.returncode == 1 and message in result.stderr, result.stderr

    altered_export = root / "altered-export"
    shutil.copytree(export, altered_export)
    public = altered_export / "public"
    output = public / "output.bin"
    content = output.read_bytes()
    for offset in (62, len(content) - 1):
        altered = bytearray(content)
        altered[offset] ^= 32
        output.write_bytes(altered)
        for verifier in ([CLI, "--verify", altered_export],
                         [sys.executable, "-I", public / "verify.py", altered_export, "--ca", root / "ca.pem"]):
            result = subprocess.run(verifier, env=env, capture_output=True, text=True, timeout=15)
            assert result.returncode == 1 and f"offset {offset} (zero-based)" in result.stderr, result.stderr

print("Verified batching, final flush, cross-checkpoint redaction, and absence of the secret throughout the export.")
