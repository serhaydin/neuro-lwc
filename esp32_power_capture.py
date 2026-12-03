from math import isfinite

POWER_COLUMNS = [
    "elapsed_ms", "bus_v", "shunt_uv", "current_ma", "power_mw",
    "gpio18_level",
]

ENERGY_COLUMNS = [
    "duration_ms", "active_samples", "mean_power_mw", "energy_mj",
]


class PowerCapture:
    def __init__(self):
        self.pending = bytearray()
        self.before = None
        self.active = []
        self.after = None

    @property
    def complete(self):
        return self.after is not None and len(self.active) >= 2

    def poll(self, port):
        waiting = port.in_waiting
        if not waiting or self.after is not None:
            return

        self.pending.extend(port.read(waiting))
        lines = self.pending.split(b"\n")
        self.pending = lines.pop()

        for line in lines:
            self.accept_line(line)
            if self.after is not None:
                break

    def accept_line(self, line):
        fields = line.strip().split(b",")
        if len(fields) != 6:
            return

        try:
            elapsed = int(fields[0])
            volts = float(fields[1])
            shunt = int(fields[2])
            current = float(fields[3])
            power = float(fields[4])
            level = int(fields[5])
        except ValueError:
            return

        if elapsed < 0 or level not in (0, 1):
            return
        if not all(isfinite(value) for value in (volts, current, power)):
            return

        row = (elapsed, volts, shunt, current, power, level)
        previous = self.active[-1] if self.active else self.before

        if previous is not None and elapsed < previous[0]:
            # A measurement-board reset starts a new timestamp sequence.
            self.before = None
            self.active.clear()
        elif previous is not None and elapsed == previous[0]:
            return

        if level == 1:
            if self.active:
                self.after = row
            else:
                self.before = row
        elif self.before is not None:
            self.active.append(row)

    def rows(self):
        if self.before is not None:
            yield self.before
        yield from self.active
        if self.after is not None:
            yield self.after

    def active_bounds_ms(self):
        return (
            (self.before[0] + self.active[0][0]) / 2,
            (self.active[-1][0] + self.after[0]) / 2,
        )

    def covers(self, expected_duration_ms):
        if not self.complete:
            return False
        start_ms, end_ms = self.active_bounds_ms()
        timestamps = [row[0] for row in self.rows()]
        return abs(end_ms - start_ms - expected_duration_ms) <= 250 and all(
            right - left <= 150 for left, right in zip(timestamps, timestamps[1:])
        )

    def energy_row(self):
        first, last = self.active[0], self.active[-1]
        start_ms, end_ms = self.active_bounds_ms()

        area_mw_ms = (first[0] - start_ms) * first[4]
        for left, right in zip(self.active, self.active[1:]):
            area_mw_ms += (right[0] - left[0]) * (left[4] + right[4]) / 2
        area_mw_ms += (end_ms - last[0]) * last[4]

        duration_ms = end_ms - start_ms
        return (
            duration_ms,
            len(self.active),
            round(area_mw_ms / duration_ms, 3),
            round(area_mw_ms / 1000, 3),
        )
