#!/usr/bin/env python3
"""Reliable single-stream UDP receiver.

Receives a byte stream from udp_send.py and writes it to PATH.
Protocol: 64 x 1400-byte packets per block, 64-bit bitmap ACKs,
per-block stop-and-wait retransmission, FIN carries total bytes + sha256.

Usage:
    python3 udp_recv.py PORT PATH [--timeout SECONDS]
"""
import argparse
import hashlib
import socket
import struct
import sys
import time

MAGIC = b"CLU1"
ACKM = b"ACK1"
FINM = b"FIN1"
HDR = struct.Struct("!4sQHHH")  # magic, block, index, count, payload length
ACK = struct.Struct("!4sQQ")    # magic, block, bitmap
FIN = struct.Struct("!4sQ")     # magic, total length


def main():
    ap = argparse.ArgumentParser(description="Reliable single-stream UDP receiver")
    ap.add_argument("port", type=int)
    ap.add_argument("path", help="output file")
    ap.add_argument("--timeout", type=float, default=90.0,
                    help="exit if no packet arrives for this many seconds (default 90)")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 16 * 1024 * 1024)
    sock.bind(("0.0.0.0", args.port))
    sock.settimeout(args.timeout)

    out = open(args.path, "wb")
    digest = hashlib.sha256()
    expected = 0          # next block we want
    buf = {}              # index -> payload for the expected block
    got = 0
    total = 0
    blocks = 0
    last_report = time.time()

    try:
        while True:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                print("TIMEOUT waiting for data", file=sys.stderr)
                return 2

            if data[:4] == FINM and len(data) >= FIN.size + 64:
                _, sender_total = FIN.unpack(data[:FIN.size])
                sender_digest = data[FIN.size:FIN.size + 64].decode()
                out.flush()
                out.close()
                mine = digest.hexdigest()
                ok = (mine == sender_digest and total == sender_total)
                print("DONE bytes=%d blocks=%d sha256=%s sender_bytes=%d match=%s"
                      % (total, blocks, mine, sender_total, ok))
                sock.sendto(b"FACK" + struct.pack("!Q", total), addr)
                return 0 if ok else 3

            if len(data) < HDR.size or data[:4] != MAGIC:
                continue
            _, block, idx, count, plen = HDR.unpack(data[:HDR.size])
            payload = data[HDR.size:HDR.size + plen]

            if block == expected:
                if idx not in buf:
                    buf[idx] = payload
                    got += 1
                if got == count:
                    for i in range(count):
                        chunk = buf[i]
                        out.write(chunk)
                        digest.update(chunk)
                        total += len(chunk)
                    expected += 1
                    buf.clear()
                    got = 0
                    blocks += 1
                    sock.sendto(ACK.pack(ACKM, block, (1 << count) - 1), addr)
                    if time.time() - last_report > 5:
                        print("recv %.1f MB" % (total / 1048576), file=sys.stderr)
                        last_report = time.time()
                else:
                    bitmap = 0
                    for i in buf:
                        bitmap |= 1 << i
                    sock.sendto(ACK.pack(ACKM, block, bitmap), addr)
            elif block < expected:
                # Duplicate block: tell the sender it is already complete.
                sock.sendto(ACK.pack(ACKM, block, (1 << count) - 1), addr)
    finally:
        if not out.closed:
            out.close()


if __name__ == "__main__":
    sys.exit(main())
