#!/usr/bin/env python3
"""Reliable single-stream UDP sender.

Reads a byte stream from stdin and sends it to udp_recv.py.
Protocol: 64 x 1400-byte packets per block, 64-bit bitmap ACKs,
per-block stop-and-wait retransmission, FIN carries total bytes + sha256.

Usage:
    tar -C /src -cf - . | python3 udp_send.py HOST PORT

Exit codes: 0 success, 2 a block could not be completed, 3 receiver checksum mismatch.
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

PAYLOAD = 1400
PACKETS_PER_BLOCK = 64
BLOCK_SIZE = PAYLOAD * PACKETS_PER_BLOCK


def main():
    ap = argparse.ArgumentParser(description="Reliable single-stream UDP sender")
    ap.add_argument("host")
    ap.add_argument("port", type=int)
    ap.add_argument("--ack-timeout", type=float, default=0.5,
                    help="seconds to wait for each block ACK (default 0.5)")
    ap.add_argument("--max-attempts", type=int, default=300,
                    help="per-block retransmission rounds (default 300)")
    args = ap.parse_args()

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 8 * 1024 * 1024)
    sock.connect((args.host, args.port))
    sock.settimeout(0.2)

    digest = hashlib.sha256()
    block = 0
    total = 0
    last_report = time.time()

    while True:
        data = sys.stdin.buffer.read(BLOCK_SIZE)
        if not data:
            break
        digest.update(data)
        total += len(data)
        count = (len(data) + PAYLOAD - 1) // PAYLOAD
        chunks = [data[i * PAYLOAD:(i + 1) * PAYLOAD] for i in range(count)]
        missing = set(range(count))

        for _ in range(args.max_attempts):
            for i in sorted(missing):
                sock.send(HDR.pack(MAGIC, block, i, count, len(chunks[i])) + chunks[i])
            deadline = time.time() + args.ack_timeout
            while time.time() < deadline:
                try:
                    pkt = sock.recv(2048)
                except socket.timeout:
                    break
                if len(pkt) < ACK.size or pkt[:4] != ACKM:
                    continue
                _, ack_block, bitmap = ACK.unpack(pkt[:ACK.size])
                if ack_block != block:
                    continue
                missing = {i for i in range(count) if not (bitmap >> i) & 1}
                if not missing:
                    break
            if not missing:
                break

        if missing:
            print("STUCK at block %d: %d packet(s) missing" % (block, len(missing)),
                  file=sys.stderr)
            return 2
        block += 1
        if time.time() - last_report > 5:
            print("sent %.1f MB" % (total / 1048576), file=sys.stderr)
            last_report = time.time()

    sender_digest = digest.hexdigest()
    for _ in range(20):
        sock.send(FIN.pack(FINM, total) + sender_digest.encode())
        try:
            pkt = sock.recv(64)
            if pkt[:4] == b"FACK":
                print("SENT bytes=%d blocks=%d sha256=%s" % (total, block, sender_digest))
                return 0
        except socket.timeout:
            pass
    print("WARNING: no final ACK from receiver", file=sys.stderr)
    print("SENT bytes=%d blocks=%d sha256=%s" % (total, block, sender_digest))
    return 3


if __name__ == "__main__":
    sys.exit(main())
