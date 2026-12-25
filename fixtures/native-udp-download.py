"""Serve an immutable synthetic 1 MiB file in the isolated UDP benchmark."""
import hashlib
from pathlib import Path
import socket
import struct
import sys
import time

large = len(sys.argv) == 3
rounds = int(sys.argv[2]) if large else 3
assert 1 <= rounds <= 3
size, block = (200000000, 1000) if large else (1048576, 1024)
data = memoryview(hashlib.shake_256(b"sdk-download-fixture-v1").digest(size))
chunks = [data[i:i + block] for i in range(0, len(data), block)]
digests = [hashlib.sha256(chunk).digest()[:8] for chunk in chunks]
inside = sys.argv[1] == "tun"
seen = [set() for _ in range(rounds)]
counts = [0] * rounds
ports = [set() for _ in range(rounds)]
with socket.socket(type=socket.SOCK_DGRAM) as server:
    server.bind(("192.168.56.103", 29472))
    server.settimeout(25)
    if inside:
        Path("ready").touch()
    else:
        print("ready", flush=True)
    start_cpu = time.process_time()
    while True:
        try:
            request, source = server.recvfrom(64)
        except TimeoutError:
            if all(len(indices) == len(chunks) for indices in seen):
                break
            raise
        if len(request) != 8 or source[0] != ("192.0.2.1" if inside else "192.168.56.1"):
            continue
        if inside and not 30000 <= source[1] <= 40000:
            raise RuntimeError("SNAT port outside fixture range")
        round_id, index = struct.unpack("<II", request)
        if round_id >= rounds or index >= len(chunks):
            continue
        first_delivery = index not in seen[round_id]
        counts[round_id] += 1
        ports[round_id].add(source[1])
        server.sendto(request + digests[index] + chunks[index], source)
        seen[round_id].add(index)
        if first_delivery and len(seen[round_id]) == len(chunks):
            if inside:
                Path(f"download-{round_id}").touch()
            if all(len(indices) == len(chunks) for indices in seen):
                server.settimeout(1)
    print(f"fixture_cpu_seconds={time.process_time() - start_cpu:.3f}",
          file=sys.stderr if inside else sys.stdout, flush=True)
    for round_id in range(rounds):
        print(f"download_target={'tun' if inside else 'direct'} round={round_id + 1} "
              f"unique={len(seen[round_id])} requests={counts[round_id]} "
              f"peer={'192.0.2.1' if inside else '192.168.56.1'}:"
              f"{','.join(map(str, sorted(ports[round_id])))}",
              file=sys.stderr if inside else sys.stdout, flush=True)
