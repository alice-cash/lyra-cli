"""Linux integration test. Build lyra in Release, then run python3 lyra/tests/signals.py."""
import os
import fcntl
import pty
from pathlib import Path
import re
import select
import shlex
import signal
import struct
import subprocess
import sys
import tempfile
import termios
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
    proc = subprocess.Popen([CLI, sys.executable, "-c", command], env=env,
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


def exercise_interactive_status(directory, terminate=False):
    env = {k: v for k, v in os.environ.items() if not k.startswith("LYRA_")}
    env.update(TERM="xterm-256color", LYRA_CHECKPOINT_SECONDS="1", LYRA_LANGUAGE="en", HOME=str(directory),
               PATH=f"{directory}:{env['PATH']}", GATE=str(directory / "unused-gate"),
               GATE_SUFFIX="unused", TEST_TSA=str(directory / "tsa.cnf"),
               LYRA_TSA_CA=str(directory / "ca.pem"), LYRA_TSA_URL="https://test.invalid")
    command = (
        "import fcntl,os,signal,struct,termios,time; "
        "size=lambda: struct.unpack('HHHH',fcntl.ioctl(0,termios.TIOCGWINSZ,b'\\0'*8))[:2]; "
        "report=lambda *_: os.write(1,('SIZE '+str(size())+'\\n').encode()); "
        "signal.signal(signal.SIGWINCH,report); "
        "signal.signal(signal.SIGINT,lambda *_:(os.write(1,b'INTERRUPTED\\n'),os._exit(0))); "
        "report(); time.sleep(1000)"
    )
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
    proc = subprocess.Popen([CLI, sys.executable, "-c", command], env=env,
                            stdin=slave, stdout=slave, stderr=slave, text=False)
    output = bytearray()

    def wait_for(needle, timeout=8):
        deadline = time.monotonic() + timeout
        while needle not in output and proc.poll() is None and time.monotonic() < deadline:
            if select.select([master], [], [], .1)[0]:
                try:
                    output.extend(os.read(master, 65536))
                except OSError:
                    break
        assert needle in output, f"Interactive session did not show {needle!r}: {output[-2000:]!r}"

    try:
        wait_for(b"SIZE (23, 80)")
        wait_for(b"TSA ")
        wait_for(b"session ")
        wait_for(b" GMT")
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 100, 0, 0))
        wait_for(b"SIZE (29, 100)")
        if terminate:
            proc.terminate()
        else:
            os.write(master, b"\x03")
            wait_for(b"INTERRUPTED")
        assert proc.wait(timeout=15) == (143 if terminate else 0), output[-2000:]
        match = re.search(rb"\[lyra\] session ([^\r\n]+)", output)
        assert match, f"Session path missing from terminal output: {output[-2000:]!r}"
        session = Path(match.group(1).decode())
        status = rb"\[lyra\] REC \| " + re.escape(session.name.encode()) + rb" \| TSA [^\r\n]* GMT"
        assert re.search(status, output), f"Status line omitted the session ID or full TSA time: {output[-2000:]!r}"
        timing = (session / "public/timing").read_text().splitlines()
        assert timing[0].endswith("80 23") and any(line.endswith("r 100 29") for line in timing), timing
        subprocess.run([CLI, "--verify", str(session)], env=env, check=True, capture_output=True)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait()
        os.close(master)
        os.close(slave)


def exercise_interactive_shell(directory):
    env = {k: v for k, v in os.environ.items() if not k.startswith("LYRA_")}
    env.update(TERM="xterm-256color", LYRA_CHECKPOINT_SECONDS="1", LYRA_LANGUAGE="en", HOME=str(directory),
               PATH=f"{directory}:{env['PATH']}", GATE=str(directory / "unused-gate"),
               GATE_SUFFIX="block-00000001.pending", TEST_TSA=str(directory / "tsa.cnf"),
               LYRA_TSA_CA=str(directory / "ca.pem"),
               LYRA_TSA_URL="https://test.invalid", PS1="LYRA_PROMPT> ")
    inputrc = directory / "inputrc"
    inputrc.write_text("set enable-bracketed-paste off\n")
    env["INPUTRC"] = str(inputrc)
    # An outer tmux interprets the actual screen updates and exposes the visible
    # cursor. Counting prompts in the raw PTY stream also counts screen repaints.
    socket = str(directory / "outer.sock")

    def tmux(*args):
        return subprocess.run(["tmux", "-S", socket, "-f", "/dev/null", *args],
                              check=True, capture_output=True, text=True, env=env).stdout

    def screen():
        return tmux("capture-pane", "-p").splitlines()

    def wait_for(predicate):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            rows = screen()
            if predicate(rows):
                return rows
            time.sleep(.05)
        raise AssertionError(rows)

    def at_prompt(rows):
        y, x = map(int, tmux("display-message", "-p", "#{cursor_y} #{cursor_x}").split())
        return y < len(rows) - 1 and rows[y] == "LYRA_PROMPT>" and x == len("LYRA_PROMPT> ")

    tmux("new-session", "-d", "-x", "90", "-y", "24", "/bin/bash", "--norc", "-i")
    try:
        tmux("set-option", "status", "off")
        tmux("send-keys", "-l", shlex.join([str(CLI), "env", "PS1=LYRA_PROMPT> ", "bash", "--noprofile", "--norc", "-i"]))
        tmux("send-keys", "Enter")
        gate = Path(env["GATE"])
        wait_for(lambda rows: gate.exists() and "TSA pending" in rows[-1] and at_prompt(rows))
        tmux("send-keys", "-l", "seq 1 ")

        def editing(rows):
            y, x = map(int, tmux("display-message", "-p", "#{cursor_y} #{cursor_x}").split())
            return y < len(rows) - 1 and rows[y] == "LYRA_PROMPT> seq 1" and x == len("LYRA_PROMPT> seq 1 ")

        wait_for(editing)
        gate.unlink()
        wait_for(lambda rows: " GMT" in rows[-1] and editing(rows))
        tmux("send-keys", "-l", "40")
        tmux("send-keys", "Enter")
        wait_for(lambda rows: "40" in rows and at_prompt(rows))
        # Send the SGR wheel reports a terminal emits over the command pane.
        wheel_up, wheel_down = "\x1b[<64;8;5M", "\x1b[<65;8;5M"
        assert tmux("display-message", "-p", "#{mouse_any_flag}").strip() == "1"
        tmux("send-keys", "-l", wheel_up)
        wait_for(lambda rows: "18" in rows and "LYRA_PROMPT>" not in rows)
        tmux("send-keys", "-l", wheel_up * 100)
        wait_for(lambda rows: "1" in rows and "40" not in rows)
        tmux("send-keys", "-l", wheel_down * 100)
        wait_for(lambda rows: "40" in rows and at_prompt(rows))
        tmux("send-keys", "S-PageUp")
        wait_for(lambda rows: "1" in rows and "40" not in rows)
        tmux("send-keys", "-N", "100", "Up")
        tmux("send-keys", "q")
        wait_for(lambda rows: "40" in rows and at_prompt(rows))
        tmux("send-keys", "C-b", "[")
        wait_for(lambda rows: "[0/" in rows[0])
        tmux("send-keys", "PageUp")
        wait_for(lambda rows: "1" in rows and "40" not in rows)
        tmux("send-keys", "q")
        wait_for(lambda rows: "40" in rows and at_prompt(rows))
        tmux("send-keys", "-l", "echo $((6*7))")
        tmux("send-keys", "Enter")
        rows = wait_for(lambda rows: "42" in rows and at_prompt(rows))
        assert sum("[lyra] REC" in row for row in rows) == 1 and "[lyra] REC" in rows[-1]
        tmux("send-keys", "-l", "exit 7")
        tmux("send-keys", "Enter")
        rows = wait_for(lambda rows: any("exit code 7" in row for row in rows))
        session = Path(next(row.split("[lyra] session ", 1)[1] for row in rows if "[lyra] session " in row))
        recorded = (session / "private/output.bin").read_bytes()
        assert b"40\r\nLYRA_PROMPT> echo $((6*7))\r\n42\r\n" in recorded
        assert recorded.count(b"19\r\n20\r\n") == 1
        assert b"[lyra] REC" not in recorded and b"TSA pending" not in recorded
        subprocess.run([CLI, "--verify", session], env=env, check=True, capture_output=True)
    finally:
        tmux("kill-server")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        authority(root)
        for termination in (signal.SIGHUP, signal.SIGINT, signal.SIGQUIT, signal.SIGTERM):
            exercise(root, termination, live=True)
            exercise(root, termination, live=False)
        exercise_interactive_status(root)
        exercise_interactive_status(root, terminate=True)
        exercise_interactive_shell(root)
    print("Verified all four signals during capture and final signing.")
