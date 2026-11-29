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
import codecs
import hashlib
import hmac
import json
import os
from pathlib import Path
import subprocess
import sys


# Keep the verifier self-contained so recipients can run it offline.
MESSAGES = {
    "Description": ("Verify a Lyra disclosure with Python 3 and OpenSSL, or derive its playback.", "Verifica los datos divulgados por Lyra con Python 3 y OpenSSL o genera su reproducción."),
    "TimingOrder": ("Timing out of order", "Los tiempos están desordenados"),
    "OutputLength": ("Invalid output length", "Longitud de salida no válida"),
    "ShortOutput": ("Short output", "Faltan bytes de salida"),
    "TimingEvent": ("Invalid timing event", "Evento de tiempo no válido"),
    "MissingOutput": ("Timing omits output", "El registro de tiempos omite parte de la salida"),
    "PlaybackMismatch": ("Playback differs from verified output or timing", "La reproducción difiere de la salida o los tiempos verificados"),
    "ExtraPlayback": ("Extra playback data", "La reproducción contiene datos adicionales"),
    "IndexHash": ("Index hash mismatch", "El hash del índice no coincide"),
    "UnknownIndex": ("Unknown proof index", "Índice de prueba desconocido"),
    "ReadmeHash": ("README hash mismatch", "El hash de README no coincide"),
    "VerifierHash": ("Verifier hash mismatch", "El hash del verificador no coincide"),
    "TimingHash": ("Timing hash mismatch", "El hash de los tiempos no coincide"),
    "ArchiveHash": ("Encrypted archive hash mismatch", "El hash del archivo cifrado no coincide"),
    "BlockCount": ("Invalid checkpoint count", "Número de puntos de control no válido"),
    "Incomplete": ("Incomplete disclosure", "Los datos divulgados están incompletos"),
    "Marker": ("Invalid redaction marker", "Marca de censura no válida"),
    "CheckpointRange": ("{0} failed for byte offsets [{1}, {2}).", "Falló {0} para los desplazamientos de bytes [{1}, {2})."),
    "ChangedByte": ("{0}: byte changed at offset {1} (zero-based).", "{0}: byte modificado en el desplazamiento {1} (desde cero)."),
    "FileMismatch": ("Export checksum mismatch for {0}", "La suma de verificación no coincide para {0}"),
    "RootMismatch": ("Merkle checkpoint mismatch", "El punto de control de Merkle no coincide"),
    "Ending": ("Invalid chain ending", "Final de cadena no válido"),
    "MissingCA": ("Supply --ca or set LYRA_TSA_CA to a trusted CA bundle.", "Indique --ca o configure LYRA_TSA_CA con un conjunto de certificados de confianza."),
    "Failure": ("Verification failed: {0}", "Falló la verificación: {0}"),
    "RedactionRanges": ("Redacted ranges (byte offset:length)", "Intervalos censurados (desplazamiento:longitud en bytes)"),
    "RedactionReason": ("Stated redaction reason", "Motivo declarado de la censura"),
    "RedactionDate": ("Redaction date (UTC, recorder clock)", "Fecha de censura (UTC, reloj de la grabadora)"),
    "VerifiedTimestamp": ("TSA time for {0}: {1}", "Sello de tiempo de {0}: {1}"),
    "BadTimestamp": ("Timestamp response has no signing time.", "La respuesta carece de una fecha de sellado."),
    "Success": ("Verified timestamp chain, byte disclosures and playback.", "Se han verificado la cadena de sellos de tiempo, los bytes divulgados y la reproducción."),
}

locale_name = next((os.environ[key] for key in ("LYRA_LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG")
                    if os.environ.get(key)), "en")
language = locale_name.lower().replace("_", "-").split(".")[0].split("-")[0]


def text(key):
    return MESSAGES[key][1 if language == "es" else 0]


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
    require(value, text("BadTimestamp"))
    times.append((path.name, value))


# The older formats provide one opening per byte. Split at the largest power
# of two below the leaf count, including for a short final block. This preserves
# the original tree shape without padding or duplicating leaves.
def root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    middle = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + root(leaves[:middle]) + root(leaves[middle:])).digest()


# The transcript is binary evidence. Decode it only for playback, using an
# incremental decoder so a UTF-8 character can span consecutive output events.
# Timing events state how many bytes to consume. Resize events consume none.
# Version 1 predates the timing file and uses fixed dimensions and zero timing.
def playback(directory):
    proof = directory if (directory / "index").is_file() else directory / "proof"
    version = (proof / "index").read_text("ascii").splitlines()[0]
    with (directory / "output.bin").open("rb") as stream:
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        if version == "lyra-final-v1":
            yield dict(version=2, width=80, height=24)
            for part in iter(lambda: stream.read(4096), b""):
                yield [0, "o", decoder.decode(part)]
            elapsed = 0
        else:
            with (proof / "timing").open(encoding="ascii") as timing:
                stamp, width, height = map(int, next(timing).split())
                yield dict(version=2, width=width, height=height, timestamp=stamp)
                elapsed = 0
                for line in timing:
                    ms, kind, *args = line.split()
                    moment = int(ms)
                    require(moment >= elapsed, text("TimingOrder"))
                    elapsed = moment
                    if kind == "o" and len(args) == 1:
                        count = int(args[0])
                        require(0 < count <= 4096, text("OutputLength"))
                        part = stream.read(count)
                        require(len(part) == count, text("ShortOutput"))
                        value = decoder.decode(part)
                        if value:
                            yield [elapsed / 1000, "o", value]
                    elif kind == "r" and len(args) == 2:
                        width, height = map(int, args)
                        yield [elapsed / 1000, "r", f"{width}x{height}"]
                    else:
                        raise ValueError(text("TimingEvent"))
                require(not stream.read(1), text("MissingOutput"))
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
                require(file.read(len(line)) == line, text("PlaybackMismatch"))
        if not create:
            require(not file.read(1), text("ExtraPlayback"))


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
                    raise ValueError(f"{text('Marker')} (offset {start + index})")
            return read_seed(witness), len(data), None, None
        if tag == b"\x01":
            seed = read_seed(witness)
        else:
            require(tag == b"\x02" and len(data) > 1, text("Marker"))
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
    require(len(value) == 32, text("Incomplete"))
    return value


# A private recording has one seed per block in salts.bin. Its original bytes
# are available, so there is no need for the tagged disclosure records.
def read_compact_block(data, witness, count, private):
    start = data.tell()
    payload = data.read(count)
    require(len(payload) == count, text("Incomplete"))
    return seed_tree(payload, witness, start, read_seed(witness) if private else None)[0]


# This diagnostic runs after a checkpoint mismatch. It tries one bit change
# at a time in visible bytes and uses cached sibling hashes to recompute just
# the affected path. A candidate is reported only if it reproduces the signed
# commitment. The mismatch still fails verification, and nothing is rewritten.
# A variable-length witness needs its saved stream position at checkpoint entry.
def locate_bit_flip(output, witness, start, end, expected, interval, witness_start=None):
    # Bound the work on unusually large checkpoints.
    if not 0 < end - start <= 65536:
        return None
    output.seek(start)
    witness.seek(start * 33 if witness_start is None else witness_start)
    payload = output.read(end - start)
    if len(payload) != end - start:
        return None

    def tree(leaves):
        if len(leaves) == 1:
            return leaves[0], 1, None, None
        split = split_count(len(leaves))
        left, right = tree(leaves[:split]), tree(leaves[split:])
        return pair(left[0], right[0]), len(leaves), left, right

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
    if witness_start is not None:
        for i in range(0, len(payload), 4096):
            trees.append(seed_tree(payload[i:i + 4096], witness, start + i, openings=visible))
    else:
        openings = witness.read(len(payload) * 33)
        if len(openings) != len(payload) * 33:
            return None
        leaves = []
        for index, value in enumerate(payload):
            tag = openings[index * 33]
            salt = openings[index * 33 + 1:(index + 1) * 33]
            if tag not in (0, 1) or (tag == 0 and value != 42):
                return None
            if tag:
                visible[start + index] = (value, salt)
            leaves.append(leaf(value, salt) if tag else salt)
        trees = [tree(leaves[i:i + 4096]) for i in range(0, len(leaves), 4096)]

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
                if interval:
                    digest = prefix.copy()
                    digest.update(candidate + suffix)
                    candidate = digest.digest()
                if candidate.hex().upper() == expected:
                    return offset, bit
    return None


# Legacy exports use a fixed 33-byte record per output byte. Tag 1 carries
# the visible byte's salt, and tag 0 carries the hidden byte's leaf hash.
# Legacy private recordings store the same salts without the tags.
def read_block(data, witness, count, private=False):
    stride = 32 if private else 33
    payload, openings = data.read(count), witness.read(count * stride)
    require(len(payload) == count and len(openings) == count * stride, text("Incomplete"))
    leaves = []
    for i, value in enumerate(payload):
        tag = 1 if private else openings[i * stride]
        salt = openings[(i + 1) * stride - 32:(i + 1) * stride]
        if tag != 1 and not (tag == 0 and value == 42):
            raise ValueError(f"{text('Marker')} (offset {data.tell() - count + i})")
        leaves.append(hashlib.sha256(bytes([0, value]) + salt).digest() if tag else salt)
    return root(leaves)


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
    require(manifest.read_bytes() == f"{digest(index)}  index\n".encode(), text("IndexHash"))
    fields = index.read_text("ascii").splitlines()
    legacy = fields[0] == "lyra-final-v1"
    compact = fields[0] == "lyra-final-v4"
    interval = compact or fields[0] == "lyra-final-v3"
    require((legacy and len(fields) == 6) or (fields[0] in ("lyra-final-v2", "lyra-final-v3", "lyra-final-v4") and len(fields) == 10),
            text("UnknownIndex"))
    # The index also commits to timing and the original documentation and
    # verifier. Newer exports keep the original copies under signed-tools/.
    # Those files are hashed as data even when a different verifier is running.
    if not legacy:
        tools = directory / "signed-tools" if flat and not private else directory
        require(digest(tools / "README.md") == fields[8], text("ReadmeHash"))
        require(digest(tools / "verify.py") == fields[9], text("VerifierHash"))
        require(digest(proof / "timing") == fields[6], text("TimingHash"))
    if archive:
        require(not legacy and digest(archive) == fields[7], text("ArchiveHash"))
    blocks, total = map(int, fields[2:4])
    valid_count = 0 <= blocks <= total if interval else blocks == (total + 4095) // 4096
    require(total >= 0 and valid_count, text("BlockCount"))
    # The first statement has an all-zero predecessor. Each later statement
    # includes the SHA-512 hash of the previous complete receipt.
    previous = "0" * 128
    witness_name = "salts.bin" if private else "witness.bin"
    with (data_directory / "output.bin").open("rb") as data, (data_directory / witness_name).open("rb") as witness:
        for number in range(1, blocks + 1):
            block = block_directory / f"block-{number:08d}"
            start = data.tell()
            witness_start = witness.tell()
            end = min(total, start + 4096)
            if interval:
                statement = block.read_text("ascii").splitlines()
                require(len(statement) == 6, text("Ending"))
                end = int(statement[3])
                require(data.tell() < end <= total, text("Ending"))
            # Legacy checkpoints sign one Merkle root. Interval checkpoints
            # sign SHA-256 over the ordered concatenation of raw block roots.
            # The signed end offset determines the final block's length.
            roots = hashlib.sha256()
            while data.tell() < end:
                read = read_compact_block if compact else read_block
                block_root = read(data, witness, min(4096, end - data.tell()), private)
                roots.update(block_root)
            commitment = roots.digest() if interval else block_root
            version = "lyra-interval-v1" if interval else "lyra-output-v1"
            expected = f"{version}\n{fields[1]}\n{number}\n{end}\n{previous}\n{commitment.hex().upper()}\n"
            timestamp(block, ca, times)
            actual = block.read_bytes()
            if actual != expected.encode():
                message = text("CheckpointRange").format(block.name, start, end)
                if not private and actual.splitlines()[:-1] == expected.encode().splitlines()[:-1]:
                    witness_end = witness.tell()
                    location = locate_bit_flip(data, witness, start, end, actual.splitlines()[-1].decode("ascii"),
                                               interval, witness_start if compact else None)
                    data.seek(end)
                    witness.seek(witness_end)
                    if location:
                        message = text("ChangedByte").format(block.name, location[0])
                failures.append(message)
            previous = digest(Path(str(block) + ".tsr"))
        # The index fixes the total length and chain tip. Exhaust both streams
        # to reject trailing output or excess witness records.
        require(data.tell() == total and not data.read(1) and not witness.read(1) and previous == fields[4], text("Ending"))
    # The private manifest hashes the original artifacts. The public index
    # commits to that manifest through a secret salt, allowing public exports
    # to avoid disclosing a raw checksum of the unredacted transcript.
    if private:
        manifest = data_directory / "end-of-session.sha512"
        salt = (data_directory / "archive.salt").read_bytes()
        require(len(salt) == 32 and hashlib.sha512(salt + manifest.read_bytes()).hexdigest().upper() == fields[5],
                text("IndexHash"))
        timestamp(manifest, ca, times)
        names = ("command.txt", "exit.txt", "output.bin", "salts.bin", "session.cast")
        expected = "".join(f"{digest(data_directory / name)}  {name}\n" for name in names)
        require(manifest.read_bytes() == expected.encode(), text("RootMismatch"))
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
            require(all(not any(c in name for c in "\\\r\n") for name in names), text("IndexHash"))
            expected = "".join(f"{digest(directory / name)}  {name}\n" for name in names)
            signed = redaction.read_bytes()
            if signed != expected.encode():
                current = set(expected.encode().splitlines())
                differences = [line[130:].decode("utf-8", errors="replace") for line in signed.splitlines()
                               if line not in current]
                failures.extend(text("FileMismatch").format(json.dumps(name)) for name in differences)
                if not differences:
                    failures.append(text("IndexHash"))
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


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=text("Description"))
    parser.add_argument("directory", type=Path, nargs="?", default=Path(__file__).resolve().parent)
    parser.add_argument("--ca", type=Path, default=default_ca())
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    if args.ca is None:
        parser.error(text("MissingCA"))
    times, failures = [], []
    redaction = None
    try:
        redaction = verify(args.directory, args.ca, args.archive, times, failures)
    except (OSError, ValueError, IndexError, StopIteration, subprocess.CalledProcessError) as error:
        failures.append(str(error))
    for name, value in times:
        print(text("VerifiedTimestamp").format(name, value))
    if redaction:
        # Older records use one reason for the entire list of ranges.
        for label, key in (("RedactionRanges", "redactions"), ("RedactionRanges", "ranges"), ("RedactionReason", "reason"),
                           ("RedactionDate", "redactedAtUtc")):
            if key in redaction:
                print(f"{text(label)}: {json.dumps(redaction[key])}")
    if failures:
        sys.stdout.flush()
        sys.exit(text("Failure").format("\n".join(failures)))
    print(text("Success"))
