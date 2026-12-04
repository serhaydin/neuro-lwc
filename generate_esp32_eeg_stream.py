import argparse
from pathlib import Path

import numpy as np
import pyedflib


def main():
    parser = argparse.ArgumentParser(description="Generate the ESP32 EEG reference stream.")
    parser.add_argument(
        "--windows",
        type=int,
        help="Number of EEG windows. Defaults to the full recording.",
    )
    args = parser.parse_args()

    raw_dir = Path(__file__).resolve().parent / "data" / "raw"
    channels = ("FP1-F7", "F7-T7", "T7-P7", "P7-O1")
    samples_per_window = 16
    with pyedflib.EdfReader(str(raw_dir / "chb01_01.edf")) as edf:
        labels = edf.getSignalLabels()
        channel_indices = [labels.index(channel) for channel in channels]
        channel_lengths = edf.getNSamples()
        full_windows = min(
            channel_lengths[index] for index in channel_indices
        ) // samples_per_window

        window_count = full_windows if args.windows is None else args.windows
        if not 1 <= window_count <= full_windows:
            parser.error(f"--windows must be between 1 and {full_windows}")

        sample_count = window_count * samples_per_window
        samples = np.stack([
            edf.readSignal(index, 0, sample_count, digital=True)
            for index in channel_indices
        ])

    windows = samples.reshape(len(channels), window_count, samples_per_window)
    payload = windows.transpose(1, 0, 2).astype("<i2").tobytes()
    output = raw_dir / f"eeg_stream_{window_count}.bin"
    output.write_bytes(payload)
    print(f"Saved {output} ({len(payload)} bytes)")


if __name__ == "__main__":
    main()
