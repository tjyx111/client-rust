"""只在 Host-Only 接口按实验 UDP 五元组转入私有命名空间。"""
from pathlib import Path
import select
import signal
import struct
import subprocess
import sys
import tempfile
import time


def run(*args):
    return subprocess.check_output(args, text=True, timeout=5).strip()


physical = "enp0s8"
host = "192.168.56.103"
windows = "192.168.56.1"
link = "svpn-direct0"
if host + "/24" not in run("ip", "-4", "addr", "show", "dev", physical):
    raise RuntimeError("Host-Only interface/address mismatch")
if any(kind in run("tc", "qdisc", "show", "dev", physical) for kind in ("clsact", "ingress")):
    raise RuntimeError("Host-Only ingress already in use")
if ":31000 " in run("ss", "-Hlun") + " ":
    raise RuntimeError("UDP test port already in use")

download = sys.argv[3:4] == ["download"]
stable = sys.argv[3:4] in (["stable-chacha-restart"], ["stable-chacha-baseline"])
restart = sys.argv[3:4] in (["restart"], ["baseline"], ["svx1-restart"], ["svx1-baseline"],
                            ["stable-chacha-restart"], ["stable-chacha-baseline"])
large = len(sys.argv) == 5 or restart
managed = sys.argv[3:4] == ["managed"]
if managed:
    large = True
    for port in (31880, 31881):
        if f":{port} " in run("ss", "-Hltn") + " ":
            raise RuntimeError("managed HTTPS port already in use")
server = subprocess.Popen([
    "unshare", "--net", "--mount", "--propagation", "private", "python3", "-B",
    sys.argv[1], sys.argv[2], sys.argv[3] if download or restart or managed else "direct-udp", *sys.argv[4:],
], stdin=subprocess.PIPE if large else None)
created_link = False
created_ingress = False
capture = None
trace = None
namespace_pin = None
try:
    namespace = Path(f"/proc/{server.pid}/ns/net")
    original = Path("/proc/self/ns/net").readlink()
    deadline = time.monotonic() + 3
    while namespace.readlink() == original:
        if server.poll() is not None or time.monotonic() >= deadline:
            raise TimeoutError("private network namespace startup")
        time.sleep(0.02)
    enter = ("nsenter", f"--net={namespace}", "--")
    # 保持 veth 对端到清理结束，避免子进程退出时并发销毁。
    namespace_pin = namespace.open("rb")
    mac = Path(f"/sys/class/net/{physical}/address").read_text().strip()
    windows_mac = "0a:00:27:00:00:04"
    run("ip", "link", "add", link, "type", "veth", "peer", "name", "outer0", "netns", str(server.pid))
    created_link = True
    run("ip", "link", "set", link, "up")
    run(*enter, "ip", "link", "set", "outer0", "address", mac, "up")
    run(*enter, "ip", "route", "add", windows + "/32", "dev", "outer0")
    run(*enter, "ip", "neigh", "replace", windows, "lladdr", windows_mac, "nud", "permanent", "dev", "outer0")
    run("tc", "qdisc", "add", "dev", link, "clsact")
    run("tc", "filter", "add", "dev", link, "ingress", "protocol", "ip", "pref", "10", "flower",
        "src_ip", host, "dst_ip", windows, "ip_proto", "udp", "src_port", "31000",
        "action", "mirred", "egress", "redirect", "dev", physical)
    run("tc", "qdisc", "add", "dev", physical, "clsact")
    created_ingress = True
    run("tc", "filter", "add", "dev", physical, "ingress", "protocol", "ip", "pref", "10", "flower",
        "src_ip", windows, "dst_ip", host, "ip_proto", "udp", "dst_port", "31000",
        "action", "mirred", "egress", "redirect", "dev", link)
    if managed:
        for port in (31880, 31881):
            run("tc", "filter", "add", "dev", physical, "ingress", "protocol", "ip",
                "pref", str(port), "flower", "src_ip", windows, "dst_ip", host,
                "ip_proto", "tcp", "dst_port", str(port),
                "action", "mirred", "egress", "redirect", "dev", link)
            run("tc", "filter", "add", "dev", link, "ingress", "protocol", "ip",
                "pref", str(port), "flower", "src_ip", host, "dst_ip", windows,
                "ip_proto", "tcp", "src_port", str(port),
                "action", "mirred", "egress", "redirect", "dev", physical)
    if stable or (download and not large):
        trace = tempfile.TemporaryFile()
    if stable or not large:
        capture = subprocess.Popen([
        "tcpdump", "-nl", "-i", physical,
        *(["--immediate-mode", "-U", "-s", "54", "-w", "-"] if stable else
          ["-s", "96", "-w", "-"] if download else ["-c", "16"]), "udp and",
        f"((src host {windows} and dst host {host} and dst port 31000) or "
        f"(src host {host} and src port 31000 and dst host {windows}))",
    ], stdout=trace if trace else sys.stderr)
    run(*enter, "ip", "addr", "add", host + "/32", "dev", "outer0")
    if large:
        if not select.select([sys.stdin.buffer], [], [], 60 if managed else 710)[0] or sys.stdin.buffer.read(1) != b"D":
            raise RuntimeError("download completion signal missing")
        for direction, device in (("up", physical), ("down", link)):
            report = run("tc", "-s", "filter", "show", "dev", device, "ingress")
            counters = [line.strip() for line in report.splitlines() if line.strip().startswith("Sent ")]
            print(f"host_only_{direction} {' '.join(counters)}", file=sys.stderr, flush=True)
        server.stdin.write(b"D")
        server.stdin.close()
    if server.wait(timeout=8 if large else 35 if download else 24) != 0:
        raise RuntimeError("isolated Release fixture failed")
    if stable or (download and not large):
        capture.send_signal(signal.SIGINT)
    if capture and capture.wait(timeout=2) != 0:
        raise RuntimeError("Host-Only packet capture failed")
    if stable:
        trace.seek(0)
        header = trace.read(24)
        byte_order = {b"\xd4\xc3\xb2\xa1": "<", b"\xa1\xb2\xc3\xd4": ">"}[header[:4]]
        assert struct.unpack_from(byte_order + "I", header, 20)[0] == 1
        uplink, downlink = [], []
        while packet_header := trace.read(16):
            size = struct.unpack_from(byte_order + "I", packet_header, 8)[0]
            packet = trace.read(size)
            if len(packet) != 54 or packet[12:14] != b"\x08\x00" or packet[14] != 0x45:
                raise RuntimeError("unexpected capture header")
            port = struct.unpack_from("!H", packet, 34)[0]
            sequence = struct.unpack_from("!Q", packet, 46)[0]
            (downlink if port == 31000 else uplink).append(sequence)
        segment = 10737418240
        if uplink != list(range(segment, segment + 600)):
            raise RuntimeError("uplink did not use its exclusive allocated range")
        if not downlink or downlink != sorted(set(downlink)) or downlink[0] != 0:
            raise RuntimeError("downlink sequence duplicated or out of order")
        if (downlink[-1] >= segment) != (sys.argv[3] == "stable-chacha-restart"):
            raise RuntimeError("unexpected downlink segment")
        old = [value for value in downlink if value < segment]
        new = [value for value in downlink if value >= segment]
        print(f"wire_up_count={len(uplink)} first={uplink[0]} last={uplink[-1]}", file=sys.stderr)
        for name, values in (("old", old), ("new", new)):
            if values:
                print(f"wire_down_{name}_count={len(values)} first={values[0]} last={values[-1]}", file=sys.stderr)
    elif download and not large:
        trace.seek(0)
        decoded = subprocess.check_output(["tcpdump", "-nr", "-"], stdin=trace, text=True, timeout=5)
        uplink = [line for line in decoded.splitlines() if f" > {host}.31000:" in line]
        downlink = [line for line in decoded.splitlines() if f"IP {host}.31000 > " in line]
        peer = uplink[0].split()[2] if uplink else "missing"
        if len(uplink) < 3072 or len(downlink) < 3072:
            raise RuntimeError("incomplete Host-Only capture")
        print(f"host_only_download peer={peer} listener={host}.31000 up={len(uplink)} down={len(downlink)}",
              file=sys.stderr)
    elif not large:
        print("host_only_capture_packets=16", file=sys.stderr)
finally:
    try:
        if capture and capture.poll() is None:
            capture.terminate()
            capture.wait(timeout=2)
        if trace:
            trace.close()
    finally:
        try:
            if created_ingress:
                run("tc", "qdisc", "del", "dev", physical, "clsact")
        finally:
            try:
                if created_link and Path(f"/sys/class/net/{link}").exists():
                    run("ip", "link", "del", link)
            finally:
                try:
                    if server.poll() is None:
                        server.terminate()
                        server.wait(timeout=5)
                finally:
                    if namespace_pin:
                        namespace_pin.close()
