#ifndef ESP32_BENCHMARK_WORKLOAD_ENCRYPT_H
#define ESP32_BENCHMARK_WORKLOAD_ENCRYPT_H

#include "workload.h"

#include <stdbool.h>
#include <stddef.h>

enum {
    PAYLOAD_BYTES = 128,
    AAD_BYTES = 12,
    KEY_BYTES = 16,
    TAG_BYTES = 16,
    CIPHERTEXT_BYTES = PAYLOAD_BYTES + TAG_BYTES,
};

typedef bool (*encrypt_packet_fn)(uint8_t *ciphertext, const uint8_t *payload,
                                  const uint8_t *aad, const uint8_t *test_key,
                                  const uint8_t *nonce);

uint32_t run_encryption_workload(encrypt_packet_fn encrypt_packet,
                                 size_t nonce_bytes);

#endif
