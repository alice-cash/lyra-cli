"""Verify a Lyra disclosure with Python 3 and OpenSSL, or derive its playback."""
# Review map
# 1. OpenSSL authenticates RFC 3161 receipts against the reviewer's CA bundle.
# 2. The final receipt binds the index, which commits to the session ID, output
#    length, checkpoint count, chain tip, and supporting file hashes.
# 3. The witness allows each disclosed byte to be checked against those original
#    checkpoint commitments. Hidden bytes contribute their original hashes.
# 4. Playback is rebuilt from the disclosed bytes and signed timing metadata.
#    An optional later receipt authenticates the export manifest and redaction record.
#
# A receipt establishes that its committed data existed by the TSA's recorded
# time. Terminal output can be fabricated, and the proof carries no independent
# assertion about who operated the terminal or whether the displayed actions occurred.
import argparse
import base64
import codecs
import gettext
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import zlib


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha512()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# Verify the signature, certificate chain and message imprint before reading the
# displayed time. The second OpenSSL command only renders the authenticated receipt.
def timestamp(path, ca, times):
    result = subprocess.run(["openssl", "ts", "-verify", "-data", str(path), "-in",
                             str(path) + ".tsr", "-CAfile", str(ca)],
                            capture_output=True, text=True, errors="replace")
    if result.returncode:
        raise ValueError(result.stderr.strip() or result.stdout.strip() or str(path))

    reply = subprocess.run(["openssl", "ts", "-reply", "-in", str(path) + ".tsr", "-text"],
                           check=True, capture_output=True, text=True)
    prefix = "Time stamp:"
    value = next((line[len(prefix):].strip() for line in reply.stdout.splitlines() if line.startswith(prefix)), "")
    require(value, _("Timestamp response has no signing time."))
    times.append((path.name, value))


# The transcript is binary evidence. Decode it only for playback, using an
# incremental decoder so a UTF-8 character can span consecutive output events.
# Timing events state how many bytes to consume. Resize events consume none.
def playback(directory):
    proof = directory if (directory / "index").is_file() else directory / "proof"
    with (directory / "output.bin").open("rb") as stream:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        with (proof / "timing").open(encoding="ascii") as timing:
            stamp, width, height = map(int, next(timing).split())
            yield dict(version=2, width=width, height=height, timestamp=stamp)
            elapsed = 0
            for line in timing:
                ms, kind, *args = line.split()
                moment = int(ms)
                require(moment >= elapsed, _("Timing out of order"))
                elapsed = moment
                if kind == "o" and len(args) == 1:
                    count = int(args[0])
                    require(0 < count <= 4096, _("Invalid output length"))
                    part = stream.read(count)
                    require(len(part) == count, _("Short output"))
                    value = decoder.decode(part)
                    if value:
                        yield [elapsed / 1000, "o", value]
                elif kind == "r" and len(args) == 2:
                    width, height = map(int, args)
                    yield [elapsed / 1000, "r", f"{width}x{height}"]
                else:
                    raise ValueError(_("Invalid timing event"))
            require(not stream.read(1), _("Timing omits output"))
        tail = decoder.decode(b"", final=True)
        if tail:
            yield [elapsed / 1000, "o", tail]


# Compare the exact serialized playback records, including the header and the
# end of the file. Lyra also calls this routine to generate a new export.
def cast(directory, create):
    path = directory / "session.cast"
    with path.open("xb" if create else "rb") as file:
        for event in playback(directory):
            line = (json.dumps(event, separators=(",", ":")) + "\n").encode("ascii")
            if create:
                file.write(line)
            else:
                require(file.read(len(line)) == line, _("Playback differs from verified output or timing"))
        if not create:
            require(not file.read(1), _("Extra playback data"))


# The prefix bytes distinguish internal nodes from leaves. Child order matters.
# A leaf commits to exactly one byte and a 32-byte secret salt.
def pair(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def leaf(value, salt):
    return hashlib.sha256(bytes([0, value]) + salt).digest()


def split_count(count):
    return 1 << ((count - 1).bit_length() - 1)


# Compact witness records are written in preorder. Each checkpoint is divided
# into consecutive blocks of at most 4096 bytes, and the byte count fixes each
# block's tree shape. A tag selects how to reconstruct the current subtree:
#   0 + 32-byte hash: all bytes in this subtree are hidden. Every output byte
#       must be the literal asterisk placeholder. Use the recorded subtree hash.
#   1 + 32-byte seed: all bytes are visible. Derive left and right child seeds
#       with HMAC-SHA-256 using the parent seed as key and a one-byte side label.
#       At a leaf, the derived seed is the salt for the visible byte.
#   2: mixed subtree. Read its two child records in left-to-right order.
# A visible subtree seed can derive its own descendants. Hiding a subtree keeps
# its seed and original bytes out of the witness.
def seed_tree(data, witness, start, seed=None, openings=None):
    """Return a Merkle root, plus children when a diagnostic needs their paths."""
    if seed is None:
        tag = witness.read(1)
        if tag == b"\x00":
            for index, value in enumerate(data):
                if value != 42:
                    raise ValueError(_("Invalid redaction marker (offset {0})").format(start + index))
            return read_seed(witness), len(data), None, None
        if tag == b"\x01":
            seed = read_seed(witness)
        else:
            require(tag == b"\x02" and len(data) > 1, _("Invalid redaction marker"))
    if len(data) == 1:
        if openings is not None:
            openings[start] = (data[0], seed)
        return leaf(data[0], seed), 1, None, None
    split = split_count(len(data))
    left_seed = None if seed is None else hmac.digest(seed, b"\x00", "sha256")
    right_seed = None if seed is None else hmac.digest(seed, b"\x01", "sha256")
    left = seed_tree(data[:split], witness, start, left_seed, openings)
    right = seed_tree(data[split:], witness, start + split, right_seed, openings)
    return pair(left[0], right[0]), len(data), left, right


# Both seeds and opaque subtree hashes occupy exactly 32 bytes. A short read
# indicates an incomplete record.
def read_seed(witness):
    value = witness.read(32)
    require(len(value) == 32, _("Incomplete disclosure"))
    return value


# A private recording has one seed per block in salts.bin. Its original bytes
# are available, so there is no need for the tagged disclosure records.
def read_compact_block(data, witness, count, private):
    start = data.tell()
    payload = data.read(count)
    require(len(payload) == count, _("Incomplete disclosure"))
    return seed_tree(payload, witness, start, read_seed(witness) if private else None)[0]


# This diagnostic runs after a checkpoint mismatch. It tries one bit change
# at a time in visible bytes and uses cached sibling hashes to recompute just
# the affected path. A candidate is reported only if it reproduces the signed
# commitment. The mismatch still fails verification, and nothing is rewritten.
# A variable-length witness needs its saved stream position at checkpoint entry.
def locate_bit_flip(output, witness, start, end, expected, witness_start):
    # Bound the work on unusually large checkpoints.
    if not 0 < end - start <= 65536:
        return None
    output.seek(start)
    witness.seek(witness_start)
    payload = output.read(end - start)
    if len(payload) != end - start:
        return None

    def paths(node, offset, siblings=()):
        _, count, left, right = node
        if left is None:
            if count == 1 and offset in visible:
                yield offset, siblings
        else:
            yield from paths(left, offset, ((False, right[0]),) + siblings)
            yield from paths(right, offset + left[1], ((True, left[0]),) + siblings)

    visible = {}
    trees = []
    for i in range(0, len(payload), 4096):
        trees.append(seed_tree(payload[i:i + 4096], witness, start + i, openings=visible))

    roots = [node[0] for node in trees]
    for number, node in enumerate(trees):
        prefix = hashlib.sha256(b"".join(roots[:number]))
        suffix = b"".join(roots[number + 1:])
        for offset, siblings in paths(node, start + number * 4096):
            value, salt = visible[offset]
            for bit in range(8):
                candidate = leaf(value ^ (1 << bit), salt)
                for on_left, sibling in siblings:
                    candidate = pair(sibling, candidate) if on_left else pair(candidate, sibling)
                digest = prefix.copy()
                digest.update(candidate + suffix)
                candidate = digest.digest()
                if candidate.hex().upper() == expected:
                    return offset, bit
    return None


def verify(directory, ca, archive, times, failures):
    if (directory / "public" / "index").is_file():
        directory = directory / "public"
    flat = (directory / "index").is_file()
    private = flat and not (directory / "witness.bin").is_file()
    proof = directory if flat else directory / "proof"
    data_directory = directory.parent / "private" if private else directory
    block_directory = proof / "blocks" if flat else proof
    index = proof / "index"
    manifest = proof / "final.sha512"
    # Authenticate the manifest first, then require its exact checksum entry
    # for the index. This binds the format and expected chain before reading it.
    timestamp(manifest, ca, times)
    require(manifest.read_bytes() == f"{digest(index)}  index\n".encode(), _("Index hash mismatch"))
    fields = index.read_text("ascii").splitlines()
    require(len(fields) == 10 and fields[0] == "lyra-final-v4", _("Unknown proof index"))
    # The index also commits to timing and the original documentation and
    # verifier. Newer exports keep the original copies under signed-tools/.
    # Those files are hashed as data even when a different verifier is running.
    tools = directory / "signed-tools" if flat and not private else directory
    require(digest(tools / "README.md") == fields[8], _("README hash mismatch"))
    require(digest(tools / "verify.py") == fields[9], _("Verifier hash mismatch"))
    require(digest(proof / "timing") == fields[6], _("Timing hash mismatch"))
    if archive:
        require(digest(archive) == fields[7], _("Encrypted archive hash mismatch"))
    blocks, total = map(int, fields[2:4])
    require(0 <= blocks <= total, _("Invalid checkpoint count"))
    # The first statement has an all-zero predecessor. Each later statement
    # includes the SHA-512 hash of the previous complete receipt.
    previous = "0" * 128
    witness_name = "salts.bin" if private else "witness.bin"
    with (data_directory / "output.bin").open("rb") as data, (data_directory / witness_name).open("rb") as witness:
        for number in range(1, blocks + 1):
            block = block_directory / f"block-{number:08d}"
            start = data.tell()
            witness_start = witness.tell()
            statement = block.read_text("ascii").splitlines()
            require(len(statement) == 6, _("Invalid chain ending"))
            end = int(statement[3])
            require(data.tell() < end <= total, _("Invalid chain ending"))
            # Sign SHA-256 over the ordered concatenation of raw block roots.
            # The signed end offset determines the final block's length.
            roots = hashlib.sha256()
            while data.tell() < end:
                block_root = read_compact_block(data, witness, min(4096, end - data.tell()), private)
                roots.update(block_root)
            commitment = roots.digest()
            expected = f"lyra-interval-v1\n{fields[1]}\n{number}\n{end}\n{previous}\n{commitment.hex().upper()}\n"
            timestamp(block, ca, times)
            actual = block.read_bytes()
            if actual != expected.encode():
                message = _("{0} failed for byte offsets [{1}, {2}).").format(block.name, start, end)
                if not private and actual.splitlines()[:-1] == expected.encode().splitlines()[:-1]:
                    witness_end = witness.tell()
                    location = locate_bit_flip(data, witness, start, end, actual.splitlines()[-1].decode("ascii"),
                                               witness_start)
                    data.seek(end)
                    witness.seek(witness_end)
                    if location:
                        message = _("{0}: byte changed at offset {1} (zero-based).").format(block.name, location[0])
                failures.append(message)
            previous = digest(Path(str(block) + ".tsr"))
        # The index fixes the total length and chain tip. Exhaust both streams
        # to reject trailing output or excess witness records.
        require(data.tell() == total and not data.read(1) and not witness.read(1) and previous == fields[4], _("Invalid chain ending"))
    # The private manifest hashes the original artifacts. The public index
    # commits to that manifest through a secret salt, allowing public exports
    # to avoid disclosing a raw checksum of the unredacted transcript.
    if private:
        manifest = data_directory / "end-of-session.sha512"
        salt = (data_directory / "archive.salt").read_bytes()
        require(len(salt) == 32 and hashlib.sha512(salt + manifest.read_bytes()).hexdigest().upper() == fields[5],
                _("Index hash mismatch"))
        timestamp(manifest, ca, times)
        names = ("command.txt", "exit.txt", "output.bin", "salts.bin", "session.cast")
        expected = "".join(f"{digest(data_directory / name)}  {name}\n" for name in names)
        require(manifest.read_bytes() == expected.encode(), _("Merkle checkpoint mismatch"))
    else:
        try:
            cast(directory, False)
        except (OSError, ValueError) as error:
            failures.append(str(error))
        # This later receipt binds the complete export. Compare the whole
        # manifest, including the file list. Show the stated reason and date
        # only when their own file hash matches the authenticated manifest.
        # The date in the JSON is recorder-supplied. The receipt has the TSA time.
        redaction = directory / "redaction.sha512"
        receipt = directory / "redaction.sha512.tsr"
        if any(path.exists() for path in (redaction, receipt, directory / "redaction.json")):
            timestamp(redaction, ca, times)
            names = sorted(path.relative_to(directory).as_posix() for path in directory.rglob("*")
                           if path.is_file() and path not in (redaction, receipt))
            require(all(not any(c in name for c in "\\\r\n") for name in names), _("Index hash mismatch"))
            expected = "".join(f"{digest(directory / name)}  {name}\n" for name in names)
            signed = redaction.read_bytes()
            if signed != expected.encode():
                current = set(expected.encode().splitlines())
                differences = [line[130:].decode("utf-8", errors="replace") for line in signed.splitlines()
                               if line not in current]
                failures.extend(_("Export checksum mismatch for {0}").format(json.dumps(name)) for name in differences)
                if not differences:
                    failures.append(_("Index hash mismatch"))
            metadata = directory / "redaction.json"
            if metadata.is_file() and f"{digest(metadata)}  redaction.json".encode() in signed.splitlines():
                return json.loads(metadata.read_text(encoding="utf-8"))
    return None


def verifier_settings():
    home_config = Path.home() / ".config/lyra/config"
    xdg = Path(os.environ.get("XDG_CONFIG_HOME", ""))
    if "LYRA_CONFIG" in os.environ:
        paths = [Path(os.environ["LYRA_CONFIG"])]
    elif xdg.is_absolute():
        paths = [xdg / "lyra/config"]
        if home_config.is_absolute():
            paths.append(home_config)
    else:
        paths = [home_config] if home_config.is_absolute() else []
    for path in paths:
        try:
            lines = path.read_text(encoding="utf-8-sig").splitlines()
        except (FileNotFoundError, NotADirectoryError):
            continue
        settings = {}
        for number, line in enumerate(lines, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            key, _separator, value = line.partition("=")
            key, value = key.strip(), value.strip()
            if not value or key not in ("language", "tsa_ca", "tsa_url", "archive_dir",
                                        "archive_public_key", "checkpoint_seconds", "log_dir"):
                raise ValueError(_("Invalid config line at {0}:{1}").format(path, number))
            if key == "tsa_ca":
                settings[key] = Path.home() / value[2:] if value.startswith("~/") else path.absolute().parent / value
            elif key == "language":
                settings[key] = value
        return settings
    return {}


# Always use the reviewer's trust configuration, independently of the evidence.
def default_ca(settings):
    configured = os.environ.get("LYRA_TSA_CA") or settings.get("tsa_ca")
    if configured:
        return Path(configured)
    for name in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"):
        if Path(name).is_file():
            return Path(name)
    return None


# Generated by bundle/locale/compile.py from the gettext catalogs.
CATALOGS = {
    "es": (
        b"eNqNVk1vJMUZrs3uemOvzQIJgSSwKT4SPIln2GWlZGNEkGNsxTBmV7bX0iqHVbm7ZqbWPV1NVfXszq5WinLILYpy"
        b"QMolBzggOICQuEU5RHH+QYAD4uvAIZGQEJccIkXK81ZV9/RMiETL9tNd9VbV8z7vR/mje0+8xPD8EL8P4jc7xthT"
        b"wD9/jfnnteOMXQC+Dvwe8EMgB/4H+A3g2ROM4Yc9iT/3AX9yIoxvA78JFMAHgCPgWeDvot2bcfxvwO/TvtH++EnG"
        b"vgN8APgE8MLJMJ4AHwPejPhH4M+BfwUuAk/OBV73Au+ndcAfA5+fC+f9Gvg48A9zYb+/zAWe70b8J/BH5Ff8bp0K"
        b"/J4GXgTuA79F/E8FPV4FzgPfB+KHfXoq7PtZ/D729XDePLANPA/8FfAacB34SZx/bD7Md+fD+bfmw/pX58P8m/NB"
        b"9/fmgy7/iuP3LDDWAf4U+BBwAPwu8DfAc8BX4vffgS3g58BngN8+Heyvng5+3Tgdzn8LeAn40engZ2cx2G0shrgl"
        b"wB3ScTHs+y5wBfgF8BHKg6UQr7WlwPdF4HPA3y+FfT5YCvn1b+BV4P13MfYo2QF/BnwJCIrsHSCkYR/fFeL4D+BJ"
        b"SsQzge/cmZCfzwCPhRQNOsf3h9nkOdt4R1h9nlJMiR9xorz7AQv84bbXnZ7FiFQTdPZ98bsVcSki8aUyuYcFzShv"
        b"lkljFnKBRzu44GNHD/l2nIUcJv/vjuNnKHcbfB+MSBqQ3mwts5qPpFG9MXcDyZOBTA5tOeS6h29lucwTMy6cTLkw"
        b"yUCNZIdtzA7xgbADPlR2KFwyYBs3C23cZKtqgve04bfP3YGBM4IXmRgfiOSQp8IJtrnV3WBbeaKHRSad5KmySaZt"
        b"aSRGU3lz5oytfCQyleIQoXKQTFXebwzi5EKrHCR0mbvJhM57qs8zlUsuHHFZvX3+Tj2tS1eUjmcy77vJEUamInFK"
        b"53wozKE0/3eCL+tez0q/b6u2cmoIblyOJIhsS3OYySbB2qPLtRyq15PG8p7RwxAaJWtuUDBsyHY21p7d3piRZcdT"
        b"grkReV9avnwwhpaB1mrwqxWNiDeUl3z5yt76CpxJtEnhBFRPDltsV1pLJjhQhnimCjZOmzFfTmVPlJmz3OmQJTYx"
        b"qnCP24lRq8N2B7QsEKePG8F2ILOCD7G96CMKeYr9lYO1E554Tc5IYXXOdsuiyMa83U4EkSF9u1d31q7t7a5dW18j"
        b"BoI7U1pajO+DMk8zJCmmSSlZJd0qp0jvYcQ6MSywuy10bn3u8lxzq/o5xYnWdMiOPqbFjYN6qOB5dKsao9D0uFeQ"
        b"7c2y8RxCkVVHeBK2w67kh7m+kfPCaKxXlOls38c8EV6FnlCZTFd93exXyVDvEPJ/hfswT0rGel2rAutUC82MQ/uh"
        b"7gXvjlGPk+X8hnIDfnnsBiBwwe91qZD57m63w+oAM10QQcsKbRW9iQz9oF8OkeeWlRTdVc5AO7rgRWiko+W/RERW"
        b"+O0n7yBXfIT8LDxC6qZUn1U5nb/Dl29Jo9sHwsoU1peNvg4W7a20DR8oT1e9DwtdrC39ydIubG9tb0zmz3fOLazr"
        b"3IFee29cwMTJm+4JiKTyp+hUg7OevrK32b44sUMZWRRjGy1PU4tZ5RcPlFuoQ8QRhAN19HrOM8HR66AiPEAPMxrK"
        b"q6O3cxpArGTslZonqmdEqtFGsxCOVGazk5SQCdpDolLJupOdR/HYsHPDiBcCEaQcgbWROD4tk2CFnueURMNDsWsk"
        b"RqoSHyxp2drO+i+29i+xLsbDbKpGZdYHA0ukj17OkZKxJWs7xfjoDfTcRE4x3VSUBKSASGUuaG509DKaoGYvHP1p"
        b"iAjSZIGOTEdJT83orGnXxb4yqki9ujQTZ4ONQLevO3dX533lypQWWOFnJ4ZsG7KGvWSOvP6qc9TfLPLilhhCODQY"
        b"3883Rv4dKyDnsNBN1hDGe9V0Cq+x288Eczo8qS9MSeaUQsEHzVGI8RxbRz2dCgGPF0Bz9y2krcG1g0XRLYrkjDur"
        b"WSUahKSSsy22KVEATTWqSyHT1yO1vhEH2M6IFns29gClK9rSemeq73BjxMgt4x3jPVqywmVWV0S4NFDOmyJzInKZ"
        b"RJJtlzADF2p1XIxLCIN/UqRBxxUdtq0dVUwqk0z4mglHRwfonwb1YinjvVFnk5y6PDDKS18i1+vwSeMqtes0FPkt"
        b"nLgrs6yZAHirLxYfV1uUnmsioI8PaYkq6FXaWqyfqfypODcjCRMj+wr+N060/u7xxe6mM8aXcGUUKxdRp/so93mz"
        b"/lVcDF2kSjfjyRHpYBa277Cj34bKp1I2pTwg3yz20AmVAmKZHb1NzKaaVbjAdum6zRsJ7SMWmkUUqHnWimcQ02LS"
        b"mca0aqqKppvpZHszpWndtLMv63eUpf4epKSo777x/958SuPqox6KDlpdeH69nXTW0mpcflELugO9ssG5Zi16Z4OD"
        b"X34bDnVaSYVq9cUz3ZrobsRYCKvG2v8CGByEfQ=="
    ),
}
# End of generated catalogs.


def translations(config_language=None):
    locale_name = os.environ.get("LYRA_LANGUAGE") or config_language or next((
        os.environ[key] for key in ("LC_ALL", "LC_MESSAGES", "LANG") if os.environ.get(key)), "en")
    language = locale_name.lower().split(".")[0].split("@")[0].replace("_", "-").split("-")[0]
    if language in CATALOGS:
        catalog = zlib.decompress(base64.b64decode(CATALOGS[language]))
        return gettext.GNUTranslations(io.BytesIO(catalog))
    return gettext.NullTranslations()


_ = translations().gettext


class VerifierHelpFormatter(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, prefix if prefix is not None else _("usage: "))


if __name__ == "__main__":
    try:
        settings = verifier_settings()
    except (OSError, ValueError) as error:
        sys.exit(str(error))
    _ = translations(settings.get("language")).gettext
    parser = argparse.ArgumentParser(
        description=_("Verify a Lyra disclosure with Python 3 and OpenSSL."),
        formatter_class=VerifierHelpFormatter, add_help=False)
    positional = parser.add_argument_group(_("positional arguments"))
    positional.add_argument("directory", type=Path, nargs="?", metavar=_("directory"),
                            default=Path(__file__).resolve().parent,
                            help=_("Session or export directory (defaults to this script's directory)."))
    options = parser.add_argument_group(_("options"))
    options.add_argument("-h", "--help", action="help", help=_("Show this help message and exit."))
    options.add_argument("--ca", type=Path, metavar=_("FILE"), default=default_ca(settings),
                         help=_("Trusted CA bundle for verifying timestamps."))
    options.add_argument("--archive", type=Path, metavar=_("FILE"),
                         help=_("Also verify the checksum of this encrypted archive."))
    args = parser.parse_args()
    if args.ca is None:
        parser.error(_("Supply --ca or set LYRA_TSA_CA to a trusted CA bundle."))
    times, failures = [], []
    redaction = None
    try:
        redaction = verify(args.directory, args.ca, args.archive, times, failures)
    except (OSError, ValueError, IndexError, StopIteration, subprocess.CalledProcessError) as error:
        failures.append(str(error))
    for name, value in times:
        print(_("TSA time for {0}: {1}").format(name, value))
    if redaction:
        # Older records use one reason for the entire list of ranges.
        for label, key in (
            (_("Redacted ranges (byte offset:length)"), "redactions"),
            (_("Redacted ranges (byte offset:length)"), "ranges"),
            (_("Stated redaction reason"), "reason"),
            (_("Redaction date (UTC, recorder clock)"), "redactedAtUtc"),
        ):
            if key in redaction:
                print(f"{label}: {json.dumps(redaction[key])}")
    if failures:
        sys.stdout.flush()
        sys.exit(_("Verification failed: {0}").format("\n".join(failures)))
    print(_("Verified timestamp chain, byte disclosures and playback."))
