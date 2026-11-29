"""Rebuild the standalone verifier's embedded GNU gettext catalogs with msgfmt."""
import base64
from pathlib import Path
import subprocess
import textwrap
import zlib


def main():
    directory = Path(__file__).resolve().parent
    verifier = directory.parent / "verify.py"
    source = verifier.read_text(encoding="utf-8")
    start = source.index("CATALOGS = {\n") + len("CATALOGS = {\n")
    end = source.index("}\n# End of generated catalogs.", start)
    lines = []
    for po in sorted(directory.glob("*/LC_MESSAGES/verify.po")):
        language = po.parents[1].name
        mo = subprocess.check_output(["msgfmt", "--check-format", "-o", "-", po])
        encoded = base64.b64encode(zlib.compress(mo, 9)).decode("ascii")
        lines.append(f'    "{language}": (')
        lines.extend(f'        b"{chunk}"' for chunk in textwrap.wrap(encoded, 88))
        lines.append("    ),")
    verifier.write_text(source[:start] + "\n".join(lines) + "\n" + source[end:], encoding="utf-8")


if __name__ == "__main__":
    main()
