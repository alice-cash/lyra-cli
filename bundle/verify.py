"""Verify a Lyra disclosure with Python 3 and OpenSSL, or derive its playback."""
import argparse
import codecs
import hashlib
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
    "RootMismatch": ("Merkle checkpoint mismatch", "El punto de control de Merkle no coincide"),
    "Ending": ("Invalid chain ending", "Final de cadena no válido"),
    "Failure": ("Verification failed: {0}", "Falló la verificación: {0}"),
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


def timestamp(path, ca):
    subprocess.run(["openssl", "ts", "-verify", "-data", str(path), "-in",
                    str(path) + ".tsr", "-CAfile", str(ca)], check=True,
                   stdout=subprocess.DEVNULL)


def root(leaves):
    if len(leaves) == 1:
        return leaves[0]
    middle = 1 << ((len(leaves) - 1).bit_length() - 1)
    return hashlib.sha256(b"\x01" + root(leaves[:middle]) + root(leaves[middle:])).digest()


def playback(directory):
    proof = directory / "proof"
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


def read_block(data, witness, count):
    payload, openings = data.read(count), witness.read(count * 33)
    require(len(payload) == count and len(openings) == count * 33, text("Incomplete"))
    leaves = []
    for i, value in enumerate(payload):
        tag = openings[i * 33]
        salt = openings[i * 33 + 1:(i + 1) * 33]
        if tag != 1 and not (tag == 0 and value == 42):
            raise ValueError(text("Marker"))
        leaves.append(hashlib.sha256(bytes([0, value]) + salt).digest() if tag else salt)
    return root(leaves)


def verify(directory, ca, archive):
    proof = directory / "proof"
    index = proof / "index"
    manifest = proof / "final.sha512"
    timestamp(manifest, ca)
    require(manifest.read_bytes() == f"{digest(index)}  index\n".encode(), text("IndexHash"))
    fields = index.read_text("ascii").splitlines()
    legacy = fields[0] == "lyra-final-v1"
    interval = fields[0] == "lyra-final-v3"
    require((legacy and len(fields) == 6) or (fields[0] in ("lyra-final-v2", "lyra-final-v3") and len(fields) == 10),
            text("UnknownIndex"))
    if not legacy:
        require(digest(directory / "README.md") == fields[8], text("ReadmeHash"))
        require(digest(directory / "verify.py") == fields[9], text("VerifierHash"))
        require(digest(proof / "timing") == fields[6], text("TimingHash"))
    if archive:
        require(not legacy and digest(archive) == fields[7], text("ArchiveHash"))
    blocks, total = map(int, fields[2:4])
    valid_count = 0 <= blocks <= total if interval else blocks == (total + 4095) // 4096
    require(total >= 0 and valid_count, text("BlockCount"))
    previous = "0" * 128
    with (directory / "output.bin").open("rb") as data, (directory / "witness.bin").open("rb") as witness:
        for number in range(1, blocks + 1):
            block = proof / f"block-{number:08d}"
            end = min(total, data.tell() + 4096)
            if interval:
                statement = block.read_text("ascii").splitlines()
                require(len(statement) == 6, text("Ending"))
                end = int(statement[3])
                require(data.tell() < end <= total, text("Ending"))
            roots = hashlib.sha256()
            while data.tell() < end:
                block_root = read_block(data, witness, min(4096, end - data.tell()))
                roots.update(block_root)
            commitment = roots.digest() if interval else block_root
            version = "lyra-interval-v1" if interval else "lyra-output-v1"
            expected = f"{version}\n{fields[1]}\n{number}\n{end}\n{previous}\n{commitment.hex().upper()}\n"
            require(block.read_bytes() == expected.encode(), text("RootMismatch"))
            timestamp(block, ca)
            previous = digest(Path(str(block) + ".tsr"))
        require(data.tell() == total and not data.read(1) and not witness.read(1) and previous == fields[4], text("Ending"))
    cast(directory, False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=text("Description"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--ca", type=Path, required=True)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    try:
        verify(args.directory, args.ca, args.archive)
    except (OSError, ValueError, IndexError, StopIteration, subprocess.CalledProcessError) as error:
        sys.exit(text("Failure").format(error))
    print(text("Success"))
