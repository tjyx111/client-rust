"""Exercise a continuous Windows UDP flow across an isolated Release restart."""
from pathlib import Path
import os
import re
import select
import socket
import struct
import sys
import time

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from encrypted_wire import check, child, encrypted, request, run, wait_for

echo = """
from pathlib import Path
import socket
import struct

with socket.socket(type=socket.SOCK_DGRAM) as server:
    server.bind(("192.168.56.103", 29472))
    Path("ready").touch()
    while True:
        data, source = server.recvfrom(64)
        assert len(data) == 4 and source[0] == "192.0.2.1"
        server.sendto(data, source)
        sequence, = struct.unpack("!I", data)
        with Path("seen").open("a") as log:
            print(sequence, file=log)
        if sequence == 40:
            Path("restart").touch()
"""


def create_record(path, index, session, address):
    record = struct.pack("!II4s", index, session, address) + os.urandom(64)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as stream:
        stream.write(record)
    return record


def wait_listener(proc):
    wait_for(lambda: "192.168.56.103:31000" in run("ss", "-Hlun"), proc)


def probe(first, command, broker, original, chains, mode):
    started = time.monotonic()
    def status(name):
        print(f"{name} elapsed_ms={int((time.monotonic() - started) * 1000)}",
              file=sys.stderr, flush=True)

    def done():
        check(select.select([sys.stdin.buffer], [], [], 25)[0], "Windows completion timeout")
        check(sys.stdin.buffer.read(1) == b"D", "Windows completion signal")

    def snapshot():
        return (
            run("ip", "-o", "link", "show", "dev", "svpn0").split(" mtu ")[0].split(":", 1)[0],
            run("ip", "-o", "link", "show", "dev", "svpn0").split(" mtu ")[1].split()[0],
            run("ip", "-4", "-o", "addr", "show", "dev", "svpn0").split(" inet ")[1].split()[0],
            tuple(re.sub(r" \[\d+:\d+\]$", "", line) if line.startswith(":") else line
                  for line in run("iptables-save").splitlines() if not line.startswith("#")),
        )

    status(f"linux_first_pid={first.pid}")
    if mode in ("baseline", "svx1-baseline", "stable-chacha-baseline"):
        done()
    else:
        wait_for(lambda: Path("restart").exists(), first)
        before = snapshot()
        status("stop_sent")
        first.terminate()
        check(first.wait(timeout=5) == 0, "first Release shutdown")
        status("first_stopped")
        check(snapshot() == before, "persistent TUN or rules changed while stopped")
        if mode in ("svx1-restart", "stable-chacha-restart"):
            record_path = Path(command[-1])
            if mode == "stable-chacha-restart":
                record_path /= "record"
                down_state = record_path.with_name("down")
                down_end = int.from_bytes(down_state.read_bytes()[:8], "big")
            record_id = record_path.stat().st_ino
            old_count = len(Path("seen").read_text().splitlines())
            status("second_launch")
            with child(command, stdout=sys.stderr) as second:
                wait_listener(second)
                status(f"linux_second_pid={second.pid}")
                check(snapshot() == before, "persistent TUN or rules changed on restart")
                check(record_path.stat().st_ino == record_id and record_path.read_bytes() == original,
                      "private record changed")
                if mode == "stable-chacha-restart":
                    next_end = int.from_bytes(down_state.read_bytes()[:8], "big")
                    check(next_end > down_end, "downlink range did not advance")
                    status(f"downlink_reserved_end_before={down_end} after={next_end}")
                done()
                rows = Path("seen").read_text().splitlines()
                last_sequence = "600" if mode == "stable-chacha-restart" else "120"
                check(len(rows) > old_count and rows[-1] == last_sequence, "no sustained second-generation RX")
                status(f"persistent_tun_nat=1 same_private_record=1 old_target_count={old_count} "
                       f"windows_target_sequences={','.join(rows)}")
                second.terminate()
                check(second.wait(timeout=5) == 0, "second Release shutdown")
            return
        with child(command) as second:
            connection, _ = broker.accept()
            with connection:
                connection.settimeout(3)
                record = connection.makefile("rb").read(77)
            check(len(record) == 76 and original[:12] == record[:12], "binding changed")
            check(original[12:44] != record[12:44] and original[44:] != record[44:], "keys reused")
            wait_for(lambda: "192.168.56.103:31000" in run("ss", "-Hlun"), second)
            status(f"linux_second_pid={second.pid} fresh_keys=2")
            check(snapshot() == before, "persistent TUN or rules changed on restart")
            done()
            rows = Path("seen").read_text().splitlines()
            # 用第二代密钥完成独立加密往返，确认新服务已能转发。
            with socket.socket(type=socket.SOCK_DGRAM) as control:
                control.settimeout(2)
                control.bind(("192.168.56.103", 0))
                frame = request("192.168.56.103", 29472, bytes.fromhex("ffffffff"), sport=46321)
                control.sendto(encrypted(ChaCha20Poly1305(record[12:44]), 0, frame),
                               ("192.168.56.103", 31000))
                reply, _ = control.recvfrom(1472)
                plain = ChaCha20Poly1305(record[44:]).decrypt(bytes(4) + reply[4:12], reply[12:], reply[:12])
                check(plain[-4:] == bytes.fromhex("ffffffff"), "fresh generation echo")
            status(f"fresh_generation_echo=1 persistent_tun_nat=1 windows_target_sequences={','.join(rows)}")
            second.terminate()
            check(second.wait(timeout=5) == 0, "second Release shutdown")
        return
    status(f"windows_target_sequences={','.join(Path('seen').read_text().splitlines())}")
