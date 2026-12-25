"""运行 Linux 隔离夹具，签发记录通过 SSH 二进制管道交付。"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

started = time.monotonic()
binary = sys.argv[1]
mode = sys.argv[2] if len(sys.argv) >= 3 else ""
large = len(sys.argv) == 4
download = mode == "download"
svx1 = mode in ("svx1-restart", "svx1-baseline")
stable = mode in ("stable-chacha-restart", "stable-chacha-baseline")
restart_probe = svx1 or stable or mode in ("restart", "baseline")
direct = download or restart_probe or mode == "direct-udp"
native = direct or mode == "native-udp"
udp_only = native or mode == "udp-only"
if native or mode == "isolated":
    for namespace in ("mnt", "net"):
        if os.readlink(f"/proc/self/ns/{namespace}") == os.readlink(f"/proc/1/ns/{namespace}"):
            raise RuntimeError(f"requires a private {namespace} namespace")
    subprocess.run(["mount", "--make-rprivate", "/"], check=True)
    subprocess.run(["mount", "-t", "tmpfs", "tmpfs", "/run"], check=True)
sys.path.insert(0, str(Path.cwd() / "tests/local/cs2"))
import encrypted_wire


def stage(name, size=0):
    milliseconds = int((time.monotonic() - started) * 1000)
    print(f"bridge_stage={name} elapsed_ms={milliseconds} bytes={size}", file=sys.stderr, flush=True)


native_target = """
import socket
from pathlib import Path

with socket.socket(type=socket.SOCK_DGRAM) as echo:
    echo.bind(("192.168.56.103", 29472))
    Path("ready").touch()
    for index in range(8):
        data, source = echo.recvfrom(1472)
        assert data == f"native-{index // 4}-{index % 4}".encode()
        assert source[0] == "192.0.2.1" and 30000 <= source[1] <= 40000
        echo.sendto(data, source)
        with open("native-observed", "a") as log:
            print(index, len(data), source[0], source[1], file=log)
"""

# 在目标命名空间用内核 TCP socket 回显，读到客户端 FIN 后发送本端 FIN。
echo_target = """
import socket
import sys
import time
from pathlib import Path

with socket.socket() as listener:
    listener.settimeout(8)
    listener.bind((sys.argv[1], 27016))
    listener.listen(1)
    Path("tcp-ready").touch()
    conn, _ = listener.accept()
    with conn:
        conn.settimeout(5)
        while data := conn.recv(4096):
            conn.sendall(data)
        conn.shutdown(socket.SHUT_WR)
        deadline = time.monotonic() + 3
        while conn.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 1)[0] != 7:
            if time.monotonic() >= deadline:
                raise TimeoutError("target TCP did not reach TCP_CLOSE")
            time.sleep(0.01)
        Path("tcp-finished").touch()
"""
encrypted_wire.echo_target = echo_target
encrypted_wire.udp_only = udp_only

source = Path(encrypted_wire.__file__).read_text()
exercise = source.split("def exercise(", 1)[1].split("        base = request", 1)[0]
exercise = "def exercise(" + exercise
exercise = exercise.replace('    run(deploy, "setup", *cfg)',
                            '    stage("tun_setup")\n    run(deploy, "setup", *cfg)', 1)
exercise = exercise.replace('        conn, _ = key_socket.accept()',
                            '        stage("broker_accept")\n        conn, _ = key_socket.accept()')
exercise = exercise.replace('        check(len(record)', '        stage("broker_read", len(record))\n        check(len(record)')
if direct:
    exercise = exercise.replace("127.0.0.1:17879", "192.168.56.103:31000")
    exercise = exercise.replace("    if old is None:", "    if old is None and not direct:")
    exercise = exercise.replace('    run(deploy, "setup", *cfg)',
                                '    run(deploy, "setup", *cfg)\n'
                                '    run("ip", "rule", "add", "pref", "50", "iif", "svpn0", "lookup", "101")', 1)
if restart_probe:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from native_udp_restart import probe, echo
    encrypted_wire.restart_probe = probe
    encrypted_wire.restart_mode = mode
    encrypted_wire.native_target = echo
if svx1 or stable:
    from native_udp_restart import create_record, wait_listener
    encrypted_wire.create_record = create_record
    encrypted_wire.wait_listener = wait_listener
    exercise = exercise.replace('"1436"', '"1400"')
    exercise = exercise.replace('"--tun-queues", "1"', '"--tun-queues", "2"')
    begin = exercise.index('    original = chains()')
    exercise = exercise[:begin] + """
    record_path = "/run/svpn-peer.record"
    record = create_record(record_path, INDEX, SESSION, ip4(PEER))
    command = command[:command.index("--encrypted-listen")] + [
        "--svx1-listen", "192.168.56.103:31000", "--svx1-record", record_path,
    ]
    with child(command, stdout=sys.stderr) as proc, socket.socket(type=socket.SOCK_DGRAM) as client:
        wait_listener(proc)
"""
    if stable:
        exercise = exercise.replace(
            '    record_path = "/run/svpn-peer.record"\n    record = create_record(record_path, INDEX, SESSION, ip4(PEER))',
            '    record_path = "/run/stable-session"\n'
            '    run(binary, "stable-chacha-init", record_path, str(INDEX), str(SESSION), PEER)\n'
            '    run(binary, "stable-chacha-reserve-up", record_path)\n'
            '    start, end = map(int, run(binary, "stable-chacha-reserve-up", record_path).split())\n'
            '    record = (Path(record_path) / "record").read_bytes()')
        exercise = exercise.replace('"--svx1-listen"', '"--stable-chacha-listen"')
        exercise = exercise.replace('"--svx1-record"', '"--stable-chacha-session"')
exercise += """
        client.settimeout(3)
        sys.stdout.buffer.write(record)
        if restart_mode.startswith("stable-chacha-"):
            sys.stdout.buffer.write(struct.pack("!QQ", start, end))
            stage(f"uplink_start={start} uplink_end={end}")
        sys.stdout.buffer.flush()
        stage("ssh_record", len(record))
        if restart_mode:
            restart_probe(proc, command, key_socket, record, chains, restart_mode)
        for _ in range(0 if direct else 24):
            header = sys.stdin.buffer.read(2)
            if not header:
                break
            check(len(header) == 2, "bridge frame header")
            command = int.from_bytes(header, "big")
            if native and command == 0x8000:
                break
            size = command & 0x7fff
            if size:
                check(56 <= size <= 1472, "bridge frame size")
                frame = sys.stdin.buffer.read(size)
                check(len(frame) == size, "bridge incomplete frame")
                client.sendto(frame, SECURE)
            if command & 0x8000:
                continue
            reply, addr = client.recvfrom(1473)
            check(addr == SECURE and len(reply) <= 1472, "isolated reply")
            sys.stdout.buffer.write(len(reply).to_bytes(2, "big") + reply)
            sys.stdout.buffer.flush()
        if download:
            check(sys.stdin.buffer.read(1) == b"D", "download completion signal")
            for round_id in range(download_rounds):
                check(Path(f"download-{round_id}").exists(), "incomplete TUN download")
            check(target.wait(timeout=4) == 0, "download target stop")
            ticks = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
            print(f"linux_release_cpu_seconds={(int(ticks[11]) + int(ticks[12])) / os.sysconf('SC_CLK_TCK'):.3f}",
                  file=sys.stderr, flush=True)
        elif native and not restart_mode:
            if direct:
                wait_for(lambda: Path("native-observed").exists() and
                         len(Path("native-observed").read_text().splitlines()) == 8, proc)
            rows = Path("native-observed").read_text().splitlines()
            ports = [int(row.split()[-1]) for row in rows]
            check(len(rows) == 8 and len(set(ports[:4])) == len(set(ports[4:])) == 1
                  and ports[0] != ports[4],
                  "expected two native endpoint groups and eight SNAT requests")
            print(f"native_tun_echo=8 snat=192.0.2.1 mapped_ports={ports[0]},{ports[4]}", file=sys.stderr, flush=True)
        elif udp_only and not restart_mode:
            rows = observed()
            check(len(rows) == 1 and rows[0][0] == GAME and rows[0][1][0] == EXIT,
                  "expected one UDP request from NAT address")
            print("tun_target_requests=1 tun_snat=1", file=sys.stderr, flush=True)
        elif not restart_mode:
            wait_for(lambda: Path("tcp-finished").exists(), proc)
        if proc.poll() is None:
            proc.terminate()
        check(proc.wait(timeout=5) == 0, "shutdown")
        check("svpn0" in run("ip", "-o", "link"), "TUN lost on server shutdown")
        run(deploy, "teardown", *cfg)
        check("svpn0" not in run("ip", "-o", "link") and not chains(), "TUN/NAT cleanup")
        stage("tun_cleanup")
"""
suite = source.split("def suite(", 1)[1].split('if __name__', 1)[0]
suite = "def suite(" + suite.split("            exercise(binary, broker, old)", 1)[0]
if not udp_only:
    suite = suite.replace(
    "                socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:",
    "                child([*enter, sys.executable, '-B', '-c', echo_target, GAME]) as echo, "
    "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as broker:",
).replace('            broker.bind("broker")',
          '            wait_for(lambda: Path("tcp-ready").exists(), echo)\n            broker.bind("broker")')
if native:
    suite = suite.replace('        with child([*enter, sys.executable, "-B", str(HERE), "targets"]) as target,',
                          '        with child([*enter, sys.executable, "-B", "-c", native_target]) as target,')
    suite = suite.replace('        run(*enter, "ip", "link", "set", "target0", "up")',
                          '        run(*enter, "ip", "addr", "add", "192.168.56.103/32", "dev", "target0")\n'
                          '        run(*enter, "ip", "link", "set", "target0", "up")\n'
                          '        run("ip", "route", "add", "192.168.56.103/32", "via", GAME, "dev", "exit0")')
encrypted_wire.stage = stage
encrypted_wire.native = native
encrypted_wire.direct = direct
encrypted_wire.native_target = native_target
encrypted_wire.restart_mode = mode if restart_probe else ""
if restart_probe:
    encrypted_wire.native_target = echo.replace("sequence == 40", "sequence == 200") if stable else echo
if direct:
    suite = suite.replace('== ["lo"]', '== ["lo", "outer0"]')
    suite = suite.replace('        run("ip", "route", "add", "192.168.56.103/32", "via", GAME, "dev", "exit0")',
                          '        run("ip", "route", "add", "192.168.56.103/32", "via", GAME, "dev", "exit0", "table", "101")\n'
                          '        run("ip", "rule", "add", "pref", "100", "lookup", "local")\n'
                          '        run("ip", "rule", "del", "pref", "0", "lookup", "local")')
if download:
    helper = str(Path(__file__).resolve().with_name("native-udp-download.py"))
    suite = suite.replace('"-c", native_target', 'download_helper, "tun", *download_args')
    # 把目标进程交给验证阶段，等其输出逐轮计数。
    suite = suite.replace("exercise(binary, broker, None)", "exercise(binary, broker, None, target)")
    exercise = exercise.replace("def exercise(binary, key_socket, old):",
                                "def exercise(binary, key_socket, old, target):")
    encrypted_wire.download_helper = helper
    encrypted_wire.download_args = sys.argv[3:] if large else []
    encrypted_wire.download_rounds = int(sys.argv[3]) if large else 3
encrypted_wire.download = download
exec(exercise + "\n" + suite, encrypted_wire.__dict__)
with tempfile.TemporaryDirectory(prefix="svpn-sdk-bridge-") as directory:
    os.chdir(directory)
    if direct:
        deadline = time.monotonic() + 5
        while "192.168.56.103/32" not in encrypted_wire.run("ip", "-4", "-o", "addr"):
            if time.monotonic() >= deadline:
                raise TimeoutError("isolated ingress setup")
            time.sleep(0.02)
    encrypted_wire.suite(binary)
