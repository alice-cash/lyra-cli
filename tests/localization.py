"""Run after a Release build. Uses the local timestamp authority fixture from signals.py."""
import hashlib
import fcntl
import json
import os
import pty
from pathlib import Path
import select
import shutil
import struct
import subprocess
import sys
import tempfile
import termios
import time

from signals import CLI, authority

with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    authority(root)
    env = {k: v for k, v in os.environ.items() if not k.startswith("LYRA_")}
    env.update(HOME=tmp, PATH=f"{tmp}:{env['PATH']}", TEST_TSA=str(root / "tsa.cnf"),
               LYRA_TSA_CA=str(root / "ca.pem"), LYRA_TSA_URL="https://test.invalid",
               GATE_SUFFIX="unused", LC_ALL="es_MX.UTF-8")

    def run(*args, language=None, code=0):
        settings = env if language is None else dict(env, LYRA_LANGUAGE=language)
        result = subprocess.run(args, env=settings, capture_output=True, text=True, timeout=20)
        assert result.returncode == code, result.stderr
        return result

    assert "uso: lyra" in run(CLI, code=2).stderr
    assert "usage: lyra" in run(CLI, language="fr-CA", code=2).stderr
    flat = root / "flat"
    flat.mkdir()
    data = bytes(range(256)) * 300
    (flat / "output.bin").write_bytes(data)
    raw = subprocess.run([CLI, "--raw", flat, "1:70000"], env=env, check=True, capture_output=True)
    assert raw.stdout == data[1:70001] and not raw.stderr
    lines = run(CLI, "--dump", flat, "27:18").stdout.splitlines()
    assert len(lines) == 2
    assert lines[0].split("|")[0].split() == ["00000027", "1B", "1C", "1D", "1E", "1F", "20", *'!"#$%&\'()*']
    assert lines[0].endswith('|..... !"#$%&\'()*|')
    assert lines[1].startswith("00000043") and lines[1].endswith("|+,|")
    for spec in ("-1:1", "1:0", "1:2:3", f"{len(data)}:1", "0:9223372036854775808"):
        result = run(CLI, "--raw", flat, spec, code=1)
        assert not result.stdout and spec in result.stderr
    (flat / "output.bin").write_bytes(b"")
    for flag in ("--raw", "--dump"):
        assert not run(CLI, flag, flat).stdout

    env.pop("XDG_CONFIG_HOME", None)
    endpoint = env.pop("LYRA_TSA_URL")
    missing = run(CLI, "touch", root / "ran", code=1)
    settings = root / ".config/lyra/tsa-server"
    assert "LYRA_TSA_URL" in missing.stderr and str(settings) in missing.stderr
    assert not (root / "ran").exists() and not (root / ".local/share/lyra/sessions").exists()
    settings.parent.mkdir(parents=True)
    settings.write_text(endpoint + "\n")
    for flag in ("--proof", "--prove", "--find-tsa-server", "--check"):
        assert "uso: lyra" in run(CLI, flag, code=1).stderr
    limited_path = root / "bin"
    limited_path.mkdir()
    (limited_path / "script").touch(mode=0o600)
    (limited_path / "curl").symlink_to(root / "curl")
    original_path = env["PATH"]
    env["PATH"] = str(limited_path)
    for language, example in [("en", "Record a command"), ("es", "Grabar un comando")]:
        usage = run(CLI, language=language, code=2).stderr
        for flag in ("-h", "--help"):
            brief = run(CLI, flag, language=language)
            assert brief.stdout == usage and not brief.stderr
            full = run(CLI, flag, "all", language=language)
            assert full.stdout.startswith(usage) and example in full.stdout and not full.stderr
            assert example not in brief.stdout
        for invalid in (["--help", "unknown"], ["-h", "all", "extra"]):
            bad = run(CLI, *invalid, language=language, code=2)
            assert not bad.stdout and bad.stderr == usage
    missing = run(CLI, "/usr/bin/touch", root / "ran", code=1)
    assert all(name in missing.stderr for name in ("sha512sum", "openssl", "script", "setsid"))
    assert "curl" not in missing.stderr
    assert not (root / "ran").exists() and not (root / ".local/share/lyra/sessions").exists()
    run(CLI, "--version")
    env["PATH"] = original_path
    result = run(CLI, "printf", "hello")
    assert "[lyra] sesión " in result.stderr
    session, = (root / ".local/share/lyra/sessions").iterdir()
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    viewer = subprocess.Popen([CLI, "--playback", session], stdin=slave, stdout=slave,
                              stderr=slave, env=env)
    os.close(slave)
    screen = bytearray()
    sent_quit = False
    deadline = time.monotonic() + 30
    while viewer.poll() is None and time.monotonic() < deadline:
        ready, _, _ = select.select([master], [], [], 0.1)
        if ready:
            try:
                screen.extend(os.read(master, 65536))
            except OSError:
                break
            if not sent_quit and b"Espacio:" in screen:
                os.write(master, b"q")
                sent_quit = True
    try:
        viewer.wait(timeout=5)
    except subprocess.TimeoutExpired:
        viewer.kill()
        raise AssertionError(f"Playback viewer did not exit after Q: {screen[-2000:]!r}")
    assert viewer.returncode == 0 and sent_quit and b"\x1b[?1049l" in screen, screen[-2000:]
    os.close(master)
    assert (session / "private/tsa-endpoint").read_text().strip() == endpoint
    assert (session / "private/exit.txt").read_text().startswith("exit code 0 after ")
    assert "," not in (session / "private/exit.txt").read_text()
    run(sys.executable, "-I", session / "public/verify.py", language="en")
    verifier = session / "public/verify.py"
    spanish = run(sys.executable, "-I", verifier, "--help", language="es-MX")
    assert not spanish.stderr and spanish.stdout.startswith("uso: ")
    lang_only = {k: v for k, v in env.items()
                 if k not in ("LYRA_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANGUAGE")}
    lang_only["LANG"] = "es_ES.UTF-8"
    from_system = subprocess.run([sys.executable, "-I", verifier, "--help"], env=lang_only,
                                 capture_output=True, text=True, check=True, timeout=20)
    assert from_system.stdout == spanish.stdout and not from_system.stderr
    for phrase in ("argumentos posicionales:", "opciones:", "directorio", "Muestra esta ayuda",
                   "--ca ARCHIVO", "--archive ARCHIVO", "certificados de confianza", "archivo cifrado"):
        assert phrase in " ".join(spanish.stdout.split()), spanish.stdout
    english = run(sys.executable, "-I", verifier, "-h", language="en").stdout
    assert english.startswith("usage: ") and "Show this help message" in english
    assert run(sys.executable, "-I", verifier, "--help", language="fr").stdout == english
    export = root / "export"
    for specs in ([], ["1:2"], ["1:2:   "], ["0:1:A", "1:1:"]):
        run(CLI, "--redact", session, export, *specs, code=1)
        assert not export.exists()
    run(CLI, "--redact", session, export, "3:1:Reason A", "0:1", "2:1:B:detail", "1:1", language="en")
    record = json.loads((export / "public/redaction.json").read_text())
    assert record["redactions"] == [
        {"offset": offset, "length": 1, "reason": reason}
        for offset, reason in [(3, "Reason A"), (0, "Reason A"), (2, "B:detail"), (1, "B:detail")]
    ]
    assert (export / "public/output.bin").read_bytes() == b"****o"
    assert (export / "public/signed-tools/README.md").read_bytes() == (session / "public/README.md").read_bytes()
    assert "Verificación de la grabación" in (export / "public/signed-tools/README.md").read_text()
    run(sys.executable, "-I", export / "public/verify.py", language="en")
    for language, message in [("es-MX", "Se han verificado"), ("en", "Verified"), ("fr", "Verified")]:
        verified = run(sys.executable, "-I", export / "public/verify.py", export, "--ca", root / "ca.pem", language=language)
        assert message in verified.stdout

    # Construct a disposable export in the older single-reason format with a local receipt.
    legacy = root / "legacy"
    shutil.copytree(export, legacy)
    public = legacy / "public"
    metadata = public / "redaction.json"
    manifest = public / "redaction.sha512"
    receipt = public / "redaction.sha512.tsr"
    metadata.write_text(json.dumps({"reason": "legacy reason", "ranges": ["0:4"],
                                    "redactedAtUtc": record["redactedAtUtc"]}) + "\n")
    manifest.write_text("".join(f"{hashlib.sha512(path.read_bytes()).hexdigest()}  {path.relative_to(public)}\n"
                                for path in sorted(public.rglob("*"))
                                if path.is_file() and path not in (manifest, receipt)))
    query = root / "legacy.tsq"
    run("openssl", "ts", "-query", "-data", manifest, "-sha256", "-cert", "-out", query)
    run("openssl", "ts", "-reply", "-config", root / "tsa.cnf", "-queryfile", query, "-out", receipt)
    run(CLI, "--verify", legacy)
    assert "legacy reason" in run(sys.executable, "-I", public / "verify.py", legacy).stdout
    metadata.write_text(metadata.read_text().replace("legacy reason", "changed"))
    run(CLI, "--verify", legacy, code=1)
    run(sys.executable, "-I", public / "verify.py", legacy, code=1)

print("Verified localized CLI, signed README, cross-language verification and English fallback.")
