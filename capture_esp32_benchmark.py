import argparse
import csv
import socket
import time
from contextlib import contextmanager
from itertools import count
from pathlib import Path
from queue import Empty, Queue
from threading import Event, Thread

import serial

from crypto_bridge import AuthenticationError, CryptoBridge
from esp32_power_capture import ENERGY_COLUMNS, POWER_COLUMNS, PowerCapture

ROOT = Path(__file__).resolve().parent
WINDOW_BYTES = 128
WINDOW_PERIOD_MS = 62.5
HEADER_BYTES = 12
TAG_BYTES = 16
PORT = 65535
UDP_RECEIVE_BUFFER_BYTES = 1024 * 1024

MEMORY_COLUMNS = [
    "heap_before_bytes", "heap_after_bytes", "ram_pilot_pass",
    "task_stack_used_bytes", "heap_allocations", "heap_allocated_bytes",
    "heap_bytes_complete",
]


class BenchmarkReport:
    def __init__(self, mode, windows):
        self.mode = mode
        self.windows = windows
        self.summary = None
        self.latencies = {}
        self.conflict = False

    @property
    def complete(self):
        if self.summary is None or self.conflict:
            return False
        uart = self.summary[0]
        return len(self.latencies) == uart and all(
            sequence in self.latencies for sequence in range(uart)
        )

    def accept(self, packet):
        kind, mode, *fields = packet.decode("ascii").split(",")
        if mode != self.mode:
            raise ValueError("Unexpected benchmark mode")
        values = [int(value) for value in fields]

        if kind == "BENCH1":
            if self.windows != 80 or len(values) < 10 or len(values) != 10 + values[0]:
                raise ValueError("Invalid legacy report length")
            self.accept_summary(values[:10])
            self.accept_latencies(0, values[10:])
            return

        if not values or values[0] != self.windows:
            raise ValueError(f"Expected a {self.windows}-window firmware profile")
        if kind == "BENCH3":
            if len(values) != 12 or values[3] not in (0, 1):
                raise ValueError("Invalid BENCH3 summary")
            uart_end_ok = values[3] == 1
            self.accept_summary(values[1:3] + values[4:], uart_end_ok)
        elif kind == "BENCH2":
            self.accept_summary(values[1:])
        elif kind == "BENCHL" and len(values) >= 3:
            self.accept_latencies(values[1], values[2:])
        else:
            raise ValueError("Invalid benchmark latency packet")

    def accept_summary(self, values, uart_end_ok=False):
        if len(values) != 10:
            raise ValueError("Invalid benchmark summary length")
        uart, sent, before, after, available, passed, stack, allocs, size, complete = values
        if not 0 <= sent <= uart <= self.windows:
            raise ValueError("Invalid benchmark packet counts")

        memory = (
            before, after, passed if available else "",
            stack if available else "", allocs if available else "",
            size if available and complete else "",
            complete if available else "",
        )
        summary = (uart, sent, memory, uart_end_ok)
        if self.summary is not None and summary != self.summary:
            self.conflict = True
            raise ValueError("Conflicting benchmark summaries")
        self.summary = summary

    def accept_latencies(self, start, samples):
        if not 0 <= start <= start + len(samples) <= self.windows:
            raise ValueError("Invalid benchmark latency range")
        for sequence, value in enumerate(samples, start):
            if self.latencies.setdefault(sequence, value) != value:
                self.conflict = True
                raise ValueError(f"Conflicting latency at sequence {sequence}")


def write_csv(folder, name, header, rows):
    with (folder / name).open("w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(header)
        writer.writerows(rows)


@contextmanager
def receive_udp():
    packets = Queue()
    stop = Event()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, UDP_RECEIVE_BUFFER_BYTES)
        sock.bind(("0.0.0.0", PORT))
        sock.settimeout(0.1)

        def receive():
            delivered = set()
            while not stop.is_set():
                try:
                    packet, peer = sock.recvfrom(2048)
                    if packet.startswith(b"EGR1") and len(packet) > 12:
                        token = packet[4:12]
                        sock.sendto(b"EGA1" + token, peer)
                        identity = (peer, token)
                        if identity in delivered:
                            continue
                        delivered.add(identity)
                        packet = packet[12:]
                except socket.timeout:
                    continue
                except OSError as error:
                    packets.put(error)
                    return
                packets.put(packet)

        receiver = Thread(target=receive, name="benchmark-udp-receiver")
        receiver.start()
        try:
            yield packets
        finally:
            stop.set()
            receiver.join()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=("baseline", "ascon", "aes-sw", "aes-hw"))
    parser.add_argument("--power-port", required=True, help="Measurement ESP32 COM port")
    parser.add_argument(
        "--input", type=Path, default=ROOT / "data" / "raw" / "eeg_stream_57600.bin",
        help="EEG binary file produced by generate_esp32_eeg_stream.py",
    )
    args = parser.parse_args()

    try:
        expected = args.input.read_bytes()
    except OSError as error:
        parser.error(str(error))

    windows, remainder = divmod(len(expected), WINDOW_BYTES)
    if remainder or not 1 <= windows <= 65536:
        parser.error("The input must contain 1 to 65536 complete 128-byte windows.")

    duration_ms = windows * WINDOW_PERIOD_MS
    crypto = None
    nonce_bytes = 0
    if args.mode != "baseline":
        algorithm = "ascon" if args.mode == "ascon" else "aes-gcm"
        crypto = CryptoBridge(algorithm)
        nonce_bytes = 16 if algorithm == "ascon" else 12

    key = bytes(range(16))
    payload_offset = HEADER_BYTES + nonce_bytes
    packet_size = payload_offset + WINDOW_BYTES + (TAG_BYTES if crypto else 0)

    report = BenchmarkReport(args.mode, windows)
    power = PowerCapture()
    matched = set()
    seen = set()
    received = 0
    supplied = 0
    usb_done = None
    serial_error = ""
    pending = bytearray()
    ready = started = False

    port = serial.Serial(baudrate=115200, timeout=0, write_timeout=1)
    port.dtr = False
    port.rts = False
    port.port = args.power_port

    try:
        with port, receive_udp() as packets:
            print(
                f"UDP {PORT} ready. Reset measurement ESP32 on {args.power_port}.",
                flush=True,
            )
            deadline = time.monotonic() + 60

            while time.monotonic() < deadline:
                if port.in_waiting:
                    pending.extend(port.read(port.in_waiting))
                    lines = pending.split(b"\n")
                    pending = lines.pop()

                    for line in lines:
                        line = line.strip()
                        if line == b"EEG_READY":
                            if ready:
                                raise ValueError("Measurement ESP32 restarted during capture")
                            ready = True
                        elif ready and line.startswith(b"EEG_PULL,"):
                            batch = int(line.split(b",", 1)[1])
                            if not started or not 1 <= batch <= min(16, windows - supplied):
                                raise ValueError(f"Invalid EEG_PULL batch: {batch}")
                            chunk = expected[
                                supplied * WINDOW_BYTES:(supplied + batch) * WINDOW_BYTES
                            ]
                            if port.write(chunk) != len(chunk):
                                raise OSError("Incomplete USB EEG write")
                            supplied += batch
                        elif ready and line.startswith(b"EEG_DONE,"):
                            _, sent, total = line.split(b",")
                            usb_done = (int(sent), int(total))
                            deadline = min(deadline, time.monotonic() + 3)
                        elif ready and line.startswith(b"EEG_ERROR,"):
                            serial_error = line.decode("ascii", errors="replace")
                            deadline = min(deadline, time.monotonic() + 3)
                        elif ready and power.after is None:
                            power.accept_line(line)

                if ready and not started and power.before is not None:
                    command = b"EEG1" + windows.to_bytes(4, "big")
                    if port.write(command) != len(command):
                        raise OSError("Incomplete USB start command")
                    started = True
                    deadline = time.monotonic() + duration_ms / 1000 + 15
                    print(f"Streaming {windows} windows ({duration_ms / 1000:g} s).", flush=True)

                if (
                    usb_done is not None and len(matched) == windows
                    and power.complete and report.complete
                ):
                    break

                try:
                    packet = packets.get(timeout=0.01)
                except Empty:
                    continue
                if isinstance(packet, OSError):
                    raise packet
                if packet.startswith(b"BENCHDBG,"):
                    print(packet.decode("ascii", errors="replace"), flush=True)
                    continue
                if not started:
                    continue

                if packet.startswith((b"BENCH3,", b"BENCHL,")):
                    try:
                        report.accept(packet)
                    except ValueError as error:
                        print(f"Invalid benchmark report: {error}")
                    continue
                if len(packet) != packet_size:
                    continue

                received += 1
                header = packet[:HEADER_BYTES]
                seq = int.from_bytes(header[:4], "big")
                if seq >= windows or seq in matched:
                    continue
                seen.add(seq)

                payload = packet[payload_offset:]
                if crypto is not None:
                    try:
                        nonce = packet[HEADER_BYTES:payload_offset]
                        payload = crypto.decrypt(payload, key, nonce, header)
                    except AuthenticationError:
                        continue

                start = seq * WINDOW_BYTES
                if payload == expected[start:start + WINDOW_BYTES]:
                    matched.add(seq)
                    if len(matched) % 960 == 0:
                        print(f"Verified {len(matched)}/{windows}", flush=True)
    except (OSError, ValueError) as error:
        serial_error = str(error)

    parent = ROOT / "benchmark_results" / args.mode
    parent.mkdir(parents=True, exist_ok=True)
    for number in count(1):
        folder = parent / f"run_{number:03d}"
        try:
            folder.mkdir()
            break
        except FileExistsError:
            continue

    uart_received = udp_sent = end_ok = ""
    if report.summary is not None:
        uart_received, udp_sent, memory, valid_end = report.summary
        end_ok = int(valid_end)
        write_csv(folder, "memory.csv", ["mode", *MEMORY_COLUMNS], [[args.mode, *memory]])

    write_csv(
        folder, "latency.csv", ["mode", "sequence", "encrypt_us"],
        ((args.mode, seq, value) for seq, value in sorted(report.latencies.items())),
    )
    write_csv(folder, "power.csv", POWER_COLUMNS, power.rows())
    write_csv(
        folder, "missing_sequences.csv", ["sequence", "eeg_status", "latency_missing"],
        (
            (seq, "verified" if seq in matched else
             "received_not_verified" if seq in seen else "not_received",
             int(seq not in report.latencies))
            for seq in range(windows)
            if seq not in matched or seq not in report.latencies
        ),
    )

    power_ok = power.covers(duration_ms)
    if power_ok:
        write_csv(folder, "energy.csv", ENERGY_COLUMNS, [power.energy_row()])
    power_status = "COMPLETE" if power_ok else "INCOMPLETE"

    passed = (
        not serial_error and supplied == windows and usb_done == (windows, windows)
        and len(matched) == windows and report.complete
        and uart_received == udp_sent == windows and end_ok == 1 and power_ok
    )
    result = "PASS" if passed else "INCOMPLETE"
    write_csv(
        folder, "validation.csv",
        ["mode", "expected", "udp_received", "verified", "uart_received", "udp_sent",
         "report_received", "power_status", "result", "usb_supplied", "measurement_sent",
         "uart_end_ok", "serial_error"],
        [[args.mode, windows, received, len(matched), uart_received, udp_sent,
          int(report.summary is not None), power_status, result, supplied,
          usb_done[0] if usb_done is not None else "", end_ok, serial_error]],
    )
    print(f"{result}: {len(matched)}/{windows} verified, "
          f"{len(report.latencies)}/{windows} latency samples, power={power_status}")
    if serial_error:
        print(f"Capture error: {serial_error}")
    print(f"Folder: {folder}")
    return 0 if passed else 1

if __name__ == "__main__":
    raise SystemExit(main())
