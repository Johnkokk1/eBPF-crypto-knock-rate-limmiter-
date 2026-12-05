#!/usr/bin/env python3
import socket
import struct
import time
import sys

SECRET_KEY_1 = 0xDEADBEEFCAFEBABE
SECRET_KEY_2 = 0x0123456789ABCDEF
MASK64 = 0xFFFFFFFFFFFFFFFF

def compute_signature(ts, src_ip_str):
    # Convert IP string (e.g., "127.0.0.1") to 32-bit network-order integer
    src_ip_int = struct.unpack("I", socket.inet_aton(src_ip_str))[0]
    ip_mix = ((src_ip_int << 32) | src_ip_int) & MASK64

    h = (ts ^ SECRET_KEY_1 ^ ip_mix) & MASK64
    h = ((h << 13) | (h >> 51)) & MASK64
    h = (h * SECRET_KEY_2) & MASK64
    h = (h ^ (h >> 33)) & MASK64
    return h

def send_knock(target_ip="127.0.0.1", source_ip="127.0.0.1", knock_port=9999, ts_offset=0):
    ts = int(time.time()) + ts_offset
    token = compute_signature(ts, source_ip)

    payload = struct.pack("QQ", ts, token)

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((source_ip, 0))
    sock.sendto(payload, (target_ip, knock_port))
    print(f"[+] Sent knock from {source_ip} -> {target_ip}:{knock_port} (TS: {ts}, offset: {ts_offset}s)")

if __name__ == "__main__":
    src = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
    offset = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    send_knock(source_ip=src, ts_offset=offset)