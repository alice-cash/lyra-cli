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


# Trust comes from --ca, the operator's environment, or the system CA bundle.
# A CA bundle carried in an export is evidence about its configuration. A
# reviewer can choose their trust roots independently of the export.
def default_ca():
    configured = os.environ.get("LYRA_TSA_CA")
    if configured:
        return Path(configured)
    for name in ("/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"):
        if Path(name).is_file():
            return Path(name)
    return None


# Generated by bundle/locale/compile.py from the gettext catalogs.
CATALOGS = {
    "es": (
        b"eNqNVk1sJEcVroRdez3rNZCE35CkCIG1hWeyyyJYOQrIeG1hsNnF410p4hDK3TUzte6paqqqxzu7WhKuSBwiFAkk"
        b"LuHAj/iRUMSBICQkHziBEEIcOCBBDogDRy5w4XtV1TM9wyJlNOOvu+rVe9/7Lf/lkTOvMnzW8PsAfvlDjD0H/PHD"
        b"LHy+9TbGrgC/DXwK+FsgB/4T+Chw5Qxj+LKn8eddwItn4vrzwMeAXwS+F9hL+y+l91eBHwb+NMn9Efh+4D+AzwLP"
        b"nI3rHwc+A9xNqIGfAX4TuAz809nI503ge+jcAmOfIF8Wor0u8CJQLUR9ryxEft9L+Abwo8Dfpfd/L0R+K4uMXSV/"
        b"gO8GfnkxxuEEuAT8ERBf9vPFqPdX6f0Pi9Hen4Ft4MPnGHsZeAm4BfzZubj/r3Nx/4mlaP/zS/H8yVLcf2kpxvv7"
        b"SzEuv0nrfwM+AWy1GHscuAq8BLyW3qtWzOUrwE8Df9mK8v9pRX/edz7aPQBeB758Pvr3+/NR7u/AJ4FnEdwD4DPL"
        b"Ue8JcJ3iDnwa+OvlmKc3lyPPRy8w9jnglQtRz1cvxHr6DvAF4C+AHyK5FcY+BfwkEJTYCIhQsK+txPx9HYhUsu+u"
        b"RL4/WIn1+FfgQ7Ek2UdYzAF9OHvwZ4HFuiSdT6bapvqhmvsgixwXk+z5hBQ3sv1Yel9NuJyQ+FJbvIPF2nqExZxQ"
        b"vVDtPJXkLlCc0zP5hlYJvlPc3p7W4Q57Z4Pv4wkpF5Rvtlk4w0fSqt6Y+4Hk2UBmx64actPDu3Jc6syOSy9zLmw2"
        b"UCPZYdvzS3wg3IAPlRsKnw3Y9p3SWD9VVW/wnrH83qX7EPBW8LIQ4yORHfNceMF2dve22a7OzLAspJc8Vy4rjKus"
        b"xGou78zZ2NUjUagcRoTSIJkr3W8swnJplAYJU2k/2TCVLyvPC6n7fqrDylxkXhnNh8IeS/t/N/iq6fWc9OTE2kTK"
        b"qyGMczmSsLQv7XEhmwwmlG9M/FW9nrSO96wZxtgrOeGGEEWF7GB789r+9pzfB4ESxK3Qfen46tEYwYq0NqJfa0mI"
        b"eCO0kq/ePNxahzOZsTmcQFiz4zXWlc6RCAzKmLBcQcYbO+arueyJqvCOexPLwGVWlf6imwqtdVh3QMcicXo5ibID"
        b"WZR8CPWiL7nQOfQrD2kvAvEJOSuFM5p1q7IsxrzdzgSRofjuvXCw+eJhd/PFrU1iILi3laPDeD+qdF6gCrFNkZJ1"
        b"VW3we5fvs0OsOC+GJbS70mgXipNrw53qa8oTnemQHL3MBjctmqGC58mteo1S0+Mhguxwnk3gELuoNhFIuA67qY+1"
        b"OdG8tAbnFZUyuxVynokQhZ5Qhcw3QmPcqothoiEW+DoPaZ72hAtxrTuoUx+0cw7dio0t+N4YDTc9zk+UH/AbYz8A"
        b"gStB1/VS6m53r8MmCWamJIKOlcYpehIFGr5fDVHnjlWU3Q3OQDu5EILQKEfHv4SMrPN7H7uPWgkZCrvwCKWL4eF5"
        b"3U6X7/PVu9Ka9pFwMof0DWtug0V7N2/DB6rTjeBDaw9nq2BZutb+7v72dP9y51Jry2gPeu3DcQkRL+/4ZxEkpZ8j"
        b"qxa2nr95uNO+OpVDGzk0YxszzdAM2eBXj5RvTVLEkYQjdfpDzQvBMcwQRXiAIWUNIq9OX9e0gFzJNAwNz1TPitxg"
        b"ThYxHbks5jepIDOMh0zlku1NNY+S2ai5IcRLgQxSjUDaSpjPqyxKZfBFSS2p2Q0KI1dZSJZ0bPNg67O7t66zPazH"
        b"3VyNqqIPBo5In76mUZJp5ho3w/j0JxiqmZxhuqOoCCgCIpda0N7o9DUMQcO+cPrGEBmkzRIjl0zJQM2aoim3Z3Rf"
        b"+SqnbUfzs6FFsH3EKYZYahTqW92jgeWQ6LtiiEhgYoQBvT0KzziB+AxL06QBTwPNJks8pvE9l53ZeOeh0ySJU01E"
        b"HwxHZyU7bpLGfCamPE30pvZd1KHFPYJDyS1KzZw7G0UdNKlDD7k1tiNR0c1o1FO+MLcTtb4VR1BnxRq7lppamZq2"
        b"dMGZ+j1eAanuVvGM9R4dWeeymJR4vAXQnzui8CJxmWaS7VcQAxeaXVyMKwQG/1ZIixEqOmzfeGqBXGaFCE0QTScH"
        b"6JpXX6lkuggoKz3Vp2HVvA2wyqtQ87cn6ZPW19FO6ewpoe/CYlcWRbMA8DS5KUJeXVkFrplAfEJKK5R1r46tw/m5"
        b"Vp7JczOTELGyr+B/w6ILl0noXj9bMaEna6HUisg6XTA61M3WW3ExjoW63GwgR6SjWFTfYaffiK1MvWkreUS+Oegw"
        b"GbUCclmcvk7MZqZPvJG6dH/qRkGHjMXuTwFq2loPDFJZTEfNmE7NdNHsdJyqtzMxnUzh4kEDjKo0XGxUFJPLbPy/"
        b"V5kyuMtoKGIk1jdYOO+mo7JyBrdZigVdaiGy0blmLwZno4MPvt6GJq9DhW4NzTM7muiyw1pMq8HZ/wJCGWUh"
    ),
}
# End of generated catalogs.


def translations():
    locale_name = next((os.environ[key] for key in ("LYRA_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG")
                        if os.environ.get(key)), "en")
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
    parser = argparse.ArgumentParser(
        description=_("Verify a Lyra disclosure with Python 3 and OpenSSL."),
        formatter_class=VerifierHelpFormatter, add_help=False)
    positional = parser.add_argument_group(_("positional arguments"))
    positional.add_argument("directory", type=Path, nargs="?", metavar=_("directory"),
                            default=Path(__file__).resolve().parent,
                            help=_("Session or export directory (defaults to this script's directory)."))
    options = parser.add_argument_group(_("options"))
    options.add_argument("-h", "--help", action="help", help=_("Show this help message and exit."))
    options.add_argument("--ca", type=Path, metavar=_("FILE"), default=default_ca(),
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
