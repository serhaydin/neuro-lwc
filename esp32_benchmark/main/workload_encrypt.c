#include "workload_encrypt.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#define BATCH_SIZE UINT32_C(256)

uint32_t run_encryption_workload(encrypt_packet_fn encrypt_packet,
                                 size_t nonce_bytes)
{
    const uint8_t payload[PAYLOAD_BYTES] = {0};
    const uint8_t aad[AAD_BYTES] = {0};
    /* Public key and synthetic data for the local benchmark. */
    const uint8_t test_key[KEY_BYTES] = {0};
    uint8_t nonce[16] = {0};
    uint8_t ciphertext[CIPHERTEXT_BYTES];
    uint8_t *counter = nonce + nonce_bytes - 4;

    for (uint32_t seq = 0; seq < BENCHMARK_PACKET_COUNT; ++seq) {
        counter[0] = (uint8_t)(seq >> 24);
        counter[1] = (uint8_t)(seq >> 16);
        counter[2] = (uint8_t)(seq >> 8);
        counter[3] = (uint8_t)seq;

        if (!encrypt_packet(ciphertext, payload, aad, test_key, nonce)) {
            return seq;
        }

        const uint32_t completed = seq + 1;
        if (completed % BATCH_SIZE == 0 && completed < BENCHMARK_PACKET_COUNT) {
            /* Let the idle task run between batches. */
            vTaskDelay(1);
        }
    }

    return BENCHMARK_PACKET_COUNT;
}
