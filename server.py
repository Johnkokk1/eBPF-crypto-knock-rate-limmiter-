#!/usr/bin/env python3
from bcc import BPF
import ctypes
import socket
import struct
import time

INTERFACE = "lo"

print(f"[*] Compiling and attaching eBPF Crypto Knocker on {INTERFACE}...")
b = BPF(src_file="crypto_knock_rate.c")
fn = b.load_func("xdp_crypto_knock", BPF.XDP)
b.attach_xdp(INTERFACE, fn, 0)

# Sync wall-clock Unix time with kernel monotonic boot time
uptime_sec = time.clock_gettime(time.CLOCK_MONOTONIC)
unix_sec = time.time()
offset = int(unix_sec - uptime_sec)
b["boot_offset"][ctypes.c_int(0)] = ctypes.c_uint64(offset)

STATUS_MAP = {
    1: "VALID KNOCK -> Port 8080 UNLOCKED for 30s!",
    2: "REJECTED -> Invalid Cryptographic Signature!",
    3: "REJECTED -> Replay Attack or Expired Timestamp!",
    4: "BLOCKED -> Rate Limit Exceeded (>50 pkts/sec)!"
}

def handle_event(cpu, data, size):
    event = b["events"].event(data)
    ip_str = socket.inet_ntoa(struct.pack("I", event.src_ip))
    ts = time.strftime("%H:%M:%S")
    msg = STATUS_MAP.get(event.status, "UNKNOWN")
    print(f"[{ts}] [{ip_str}] {msg}")

b["events"].open_perf_buffer(handle_event)

print("[+] Active! Port 8080 is LOCKED. Listening for crypto knocks on UDP 9999...")

try:
    while True:
        b.perf_buffer_poll()
except KeyboardInterrupt:
    print("\n[-] Detaching XDP program...")
    b.remove_xdp(INTERFACE, 0)
