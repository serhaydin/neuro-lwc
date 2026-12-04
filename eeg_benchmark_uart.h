#ifndef EEG_BENCHMARK_UART_H
#define EEG_BENCHMARK_UART_H

#include <stdint.h>
#ifndef EEG_UART_SEQUENCE_BYTES
#define EEG_UART_SEQUENCE_BYTES (EEG_WINDOW_COUNT <= 256 ? 1 : 2)
#endif

enum {
    EEG_WINDOW_BYTES = 128,
    EEG_WINDOW_PERIOD_US = 62500,
    EEG_UART_HEADER_BYTES = 3 + EEG_UART_SEQUENCE_BYTES,
    EEG_UART_MAGIC = 0x454547,  // 'E', 'E', 'G'
};

static inline void eeg_uart_write_header(uint8_t *frame, uint16_t sequence)
{
    frame[0] = 'E';
    frame[1] = 'E';
    frame[2] = 'G';
    if (EEG_UART_SEQUENCE_BYTES == 2) {
        frame[3] = (uint8_t)(sequence >> 8);
    }
    frame[EEG_UART_HEADER_BYTES - 1] = (uint8_t)sequence;
}

static inline uint16_t eeg_uart_read_sequence(const uint8_t *frame)
{
    if (EEG_UART_SEQUENCE_BYTES == 2) {
        return ((uint16_t)frame[3] << 8) | frame[4];
    }
    return frame[3];
}

#endif
