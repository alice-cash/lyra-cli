"""Run after a Release build. Uses the local timestamp authority fixture from signals.py."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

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
    result = run(CLI, "--prove", "printf", "hello")
    assert "[lyra] sesión " in result.stderr
    session, = (root / ".local/share/lyra/sessions").iterdir()
    assert (session / "private/exit.txt").read_text().startswith("exit code 0 after ")
    assert "," not in (session / "private/exit.txt").read_text()
    run(sys.executable, "-I", session / "public/verify.py", language="en")
    export = root / "export"
    run(CLI, "--redact", session, export, "1:2", language="en")
    assert (export / "public/signed-tools/README.md").read_bytes() == (session / "public/README.md").read_bytes()
    assert "Verificación de la grabación" in (export / "public/signed-tools/README.md").read_text()
    run(sys.executable, "-I", export / "public/verify.py", language="en")
    for language, message in [("es-MX", "Se han verificado"), ("en", "Verified"), ("fr", "Verified")]:
        verified = run(sys.executable, "-I", export / "public/verify.py", export, "--ca", root / "ca.pem", language=language)
        assert message in verified.stdout

print("Verified localized CLI, signed README, cross-language verification and English fallback.")
