import argparse
import csv
import socket
import time
from itertools import count
from pathlib import Path

from crypto_bridge import AuthenticationError, CryptoBridge
from contextlib import nullcontext

import serial

from esp32_power_capture import ENERGY_COLUMNS, POWER_COLUMNS, PowerCapture
ROOT = Path(__file__).resolve().parent
WINDOW_BYTES = 128
WINDOW_COUNT = 80
HEADER_BYTES = 12
TAG_BYTES = 16
PORT = 65535

MEMORY_COLUMNS = [
    "heap_before_bytes", "heap_after_bytes", "ram_pilot_pass",
    "task_stack_used_bytes", "heap_allocations", "heap_allocated_bytes",
    "heap_bytes_complete",
]


def parse_report(packet, mode):
    fields = packet.decode("ascii").split(",")
    if len(fields) < 12 or fields[1] != mode:
        raise ValueError("Invalid benchmark report header")

    uart, sent, before, after, available, passed, stack, allocs, size, complete = (
        int(value) for value in fields[2:12]
    )
    samples = [int(value) for value in fields[12:]]

    if not 0 <= sent <= uart <= WINDOW_COUNT or len(samples) != uart:
        raise ValueError("Invalid benchmark report counts")

    memory = [
        before, after, passed if available else "",
        stack if available else "", allocs if available else "",
        size if available and complete else "",
        complete if available else "",
    ]
    return uart, sent, memory, samples


def write_csv(folder, name, header, rows):
    with (folder / name).open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("baseline", "ascon", "aes-sw", "aes-hw"))
    parser.add_argument("--power-port", help="INA219 seri portu, örneğin COM7")
    args = parser.parse_args()

    crypto = None
    nonce_bytes = 0
    if args.mode != "baseline":
        algorithm = "ascon" if args.mode == "ascon" else "aes-gcm"
        crypto = CryptoBridge(algorithm)
        nonce_bytes = 16 if algorithm == "ascon" else 12

    payload_offset = HEADER_BYTES + nonce_bytes
    packet_size = payload_offset + WINDOW_BYTES + (TAG_BYTES if crypto else 0)
    expected = (ROOT / "data" / "raw" / "eeg_stream_80.bin").read_bytes()
    if len(expected) != WINDOW_COUNT * WINDOW_BYTES:
        raise ValueError("Unexpected EEG reference file size")

    matched = set()
    received = 0
    report = None

    power_capture = PowerCapture() if args.power_port else None
    power_port = None

    if args.power_port:
        power_port = serial.Serial(baudrate=115200, timeout=0)
        power_port.dtr = False
        power_port.rts = False
        power_port.port = args.power_port

    with (
        socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock,
        power_port if power_port is not None else nullcontext(),
    ):
        sock.bind(("0.0.0.0", PORT))
        print(f"UDP {PORT} dinleniyor. Simdi COM7'yi resetle.", flush=True)
        deadline = time.monotonic() + 60

        while True:
            if power_capture is not None:
                power_capture.poll(power_port)

            udp_complete = report is not None and len(matched) == WINDOW_COUNT
            power_complete = power_capture is None or power_capture.complete
            if udp_complete and power_complete:
                break

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break

            sock.settimeout(min(remaining, 0.1) if power_capture else remaining)
            try:
                packet, _ = sock.recvfrom(2048)
            except socket.timeout:
                continue

            if packet.startswith(b"BENCH1,"):
                try:
                    report = parse_report(packet, args.mode)
                except ValueError as error:
                    print(f"Benchmark raporu gecersiz: {error}")
                continue

            if len(packet) != packet_size:
                continue

            received += 1
            header = packet[:HEADER_BYTES]
            seq = int.from_bytes(header[:4], "big")
            if seq >= WINDOW_COUNT:
                continue

            payload = packet[payload_offset:]
            if crypto:
                try:
                    payload = crypto.decrypt(
                        payload, bytes(range(16)),
                        packet[HEADER_BYTES:payload_offset], header,
                    )
                except AuthenticationError:
                    continue

            start = seq * WINDOW_BYTES
            if payload == expected[start:start + WINDOW_BYTES]:
                matched.add(seq)

    parent = ROOT / "benchmark_results" / args.mode
    parent.mkdir(parents=True, exist_ok=True)
    for number in count(1):
        folder = parent / f"run_{number:03d}"
        try:
            folder.mkdir()
            break
        except FileExistsError:
            continue

    uart, sent = "", ""
    if report is not None:
        uart, sent, memory, samples = report
        write_csv(folder, "memory.csv", ["mode", *MEMORY_COLUMNS],
                  [[args.mode, *memory]])
        write_csv(folder, "latency.csv", ["mode", "sequence", "encrypt_us"],
                  ((args.mode, seq, value) for seq, value in enumerate(samples)))

    power_status = ""
    if power_capture is not None:
        write_csv(folder, "power.csv", POWER_COLUMNS, power_capture.rows())
        power_status = "COMPLETE" if power_capture.complete else "INCOMPLETE"

        if power_capture.complete:
            write_csv(folder, "energy.csv", ENERGY_COLUMNS,
                      [power_capture.energy_row()])

    passed = (
            len(matched) == WINDOW_COUNT
            and report is not None
            and uart == sent == WINDOW_COUNT
            and (power_capture is None or power_capture.complete)
    )
    result = "PASS" if passed else "INCOMPLETE"

    write_csv(
        folder, "validation.csv",
        ["mode", "expected", "udp_received", "verified", "uart_received",
         "udp_sent", "report_received", "power_status", "result"],
        [[args.mode, WINDOW_COUNT, received, len(matched), uart, sent,
          int(report is not None), power_status, result]],
    )

    print(f"{result}: {args.mode} {len(matched)}/{WINDOW_COUNT}, "
          f"rapor={report is not None}, guc={power_status or 'kapali'}")
    print(f"Klasor: {folder}")
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())