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

    custom = root / "custom" / "settings.conf"
    env["LYRA_CONFIG"] = str(custom)
    run(CLI, "--version")
    defaults = custom.read_text()
    assert [line for line in defaults.splitlines() if line and not line.startswith("#")] == [
        "log_dir=~/.local/share/lyra", "checkpoint_seconds=15"]
    assert env["LYRA_TSA_URL"] not in defaults and env["LYRA_TSA_CA"] not in defaults
    custom.write_text("language=en\n")
    assert "usage: lyra" in run(CLI, "--help").stdout
    assert "uso: lyra" in run(CLI, "--help", language="es").stdout
    assert custom.read_text() == "language=en\n"
    custom.write_text("# typo on the next line\nunknown_key=value\n")
    assert f"{custom}:2" in run(CLI, "--help", code=1).stderr
    del env["LYRA_CONFIG"]
    env.pop("XDG_CONFIG_HOME", None)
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

    endpoint = env.pop("LYRA_TSA_URL")
    missing = run(CLI, "touch", root / "ran", code=1)
    settings = root / ".config/lyra/tsa-server"
    assert "LYRA_TSA_URL" in missing.stderr and str(settings.with_name("config")) in missing.stderr
    assert not (root / "ran").exists() and not (root / ".local/share/lyra/sessions").exists()
    assert settings.with_name("config").read_text() == defaults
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
    result = run(CLI, "printf", "helloworld")
    assert "[lyra] sesión " in result.stderr
    session, = (root / ".local/share/lyra/sessions").iterdir()

    assert result.stderr.splitlines()[-1].endswith(f" | ID de sesión {session.name}")
    assert run(CLI, "--dump", session.name, "0:5").stdout == run(CLI, "--dump", session, "0:5").stdout

    def playback_search():
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        viewer = subprocess.Popen([CLI, "--playback", session.name], stdin=slave,
                                  stdout=slave, stderr=slave, env=env)
        os.close(slave)
        screen = bytearray()

        def wait_for(needle, count=1):
            deadline = time.monotonic() + 10
            while screen.count(needle) < count and viewer.poll() is None and time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        screen.extend(os.read(master, 65536))
                    except OSError:
                        break
            assert screen.count(needle) >= count, \
                f"Playback search UI did not show {needle!r}: {screen[-2000:]!r}"

        try:
            wait_for(b"R: censurar")
            wait_for(b"/:buscar")
            wait_for(b"n/N:repetir")
            wait_for(b"V: glifos")
            os.write(master, b"v")
            wait_for(b"V: puntos")
            os.write(master, b"v")
            wait_for(b"V: glifos", 2)
            os.write(master, b"/")
            wait_for(b"Buscar: /")
            os.write(master, b"world\r")
            wait_for(b"\x1b[1;6H")
            wait_for(b"\x1b[4m")
            underline_count = screen.count(b"\x1b[4m")
            os.write(master, b"/\r")
            wait_for(b"\x1b[4m", underline_count + 1)
            os.write(master, b"nNq")
            viewer.wait(timeout=20)
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    screen.extend(os.read(master, 65536))
                except OSError:
                    pass
            assert viewer.returncode == 0 and b"\x1b[?1049l" in screen, screen[-2000:]
        finally:
            if viewer.poll() is None:
                viewer.kill()
                viewer.wait()
            os.close(master)

    def playback_selection(export, reason, spans, initial_count, final_count, hover_reason=None):
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        viewer = subprocess.Popen([CLI, "--playback", session, export], stdin=slave,
                                  stdout=slave, stderr=slave, env=env)
        os.close(slave)
        screen = bytearray()

        def wait_for(needle):
            deadline = time.monotonic() + 10
            while needle not in screen and viewer.poll() is None and time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        screen.extend(os.read(master, 65536))
                    except OSError:
                        break
            assert needle in screen, f"Playback UI did not show {needle!r}: {screen[-2000:]!r}"

        def wait_for_count(needle, count):
            deadline = time.monotonic() + 10
            while screen.count(needle) < count and viewer.poll() is None and time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if ready:
                    try:
                        screen.extend(os.read(master, 65536))
                    except OSError:
                        break
            assert screen.count(needle) >= count, f"Playback cursor did not move to {needle!r}"

        try:
            wait_for(b"R: censurar")
            os.write(master, b"r")
            wait_for(b"Espacio: marcar inicio")
            assert f"Censuras: {initial_count}".encode() in screen, "Unexpected saved redaction ranges"
            if hover_reason:
                assert f"Censuras: {initial_count} - {hover_reason}".encode() in screen, \
                    "Saved redaction reason was not shown"
            position = 0

            def move_right():
                nonlocal position
                position += 1
                cursor = f"\x1b[1;{position + 1}H".encode()
                wait_for_count(cursor, screen.count(cursor) + 1)

            for start, end in spans:
                while position < start:
                    os.write(master, b"\x1bOC")
                    move_right()
                os.write(master, b" ")
                wait_for(b"Espacio: marcar fin")
                while position < end:
                    os.write(master, b"\x1bOC")
                    move_right()
                os.write(master, b" ")
            if spans:
                wait_for(f"Censuras: {final_count}".encode())
            os.write(master, b"\x1b")
            if final_count > 0:
                wait_for(b"Motivo (")
                os.write(master, b"\x1b" if reason is None else reason.encode() + b"\r")
            try:
                viewer.wait(timeout=20)
            except subprocess.TimeoutExpired:
                viewer.kill()
                raise AssertionError(f"Playback viewer did not finish: {screen[-2000:]!r}")
            ready, _, _ = select.select([master], [], [], 0.1)
            if ready:
                try:
                    screen.extend(os.read(master, 65536))
                except OSError:
                    pass
            assert viewer.returncode == 0 and b"\x1b[?1049l" in screen, screen[-2000:]
        finally:
            if viewer.poll() is None:
                viewer.kill()
                viewer.wait()
            os.close(master)

    playback_search()
    playback_export = root / "playback-export"
    playback_selection(playback_export, "first edit", [(0, 5)], 0, 1)
    assert (playback_export / "public/output.bin").read_bytes() == b"*****world"
    assert json.loads((playback_export / "public/redaction.json").read_text())["redactions"] == [
        {"offset": 0, "length": 5, "reason": "first edit"}
    ]
    playback_export_second = root / "playback-export-second"
    playback_selection(playback_export_second, "second edit", [(5, 10)], 1, 2,
                       hover_reason="first edit")
    assert (playback_export_second / "public/output.bin").read_bytes() == b"**********"
    assert json.loads((playback_export_second / "public/redaction.json").read_text())["redactions"] == [
        {"offset": 0, "length": 5, "reason": "first edit"},
        {"offset": 5, "length": 5, "reason": "second edit"},
    ]
    run(sys.executable, "-I", playback_export_second / "public/verify.py", language="en")
    unredacted_export = root / "playback-unredacted-export"
    playback_selection(unredacted_export, None, [(0, 5), (5, 10)], 2, 0)
    assert not unredacted_export.exists(), "Unredacting all ranges should not create an export"
    blank_export = root / "playback-blank-cancel"
    playback_selection(blank_export, "", [(0, 5)], 0, 1)
    assert not blank_export.exists(), "A blank reason should cancel the export"
    esc_export = root / "playback-esc-cancel"
    playback_selection(esc_export, None, [], 1, 1)
    assert not esc_export.exists(), "Esc in the reason prompt should cancel the export"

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
    assert (export / "public/output.bin").read_bytes() == b"****oworld"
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
