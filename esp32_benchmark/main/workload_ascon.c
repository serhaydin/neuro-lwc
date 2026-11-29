#include "workload_encrypt.h"

#include "ascon_aead.h"

static bool encrypt_packet(uint8_t *ciphertext, const uint8_t *payload,
                           const uint8_t *aad, const uint8_t *test_key,
                           const uint8_t *nonce)
{
    size_t ciphertext_len = 0;
    return ascon_aead_encrypt(ciphertext, CIPHERTEXT_BYTES, &ciphertext_len,
                              payload, PAYLOAD_BYTES, aad, AAD_BYTES,
                              test_key, nonce) == ASCON_AEAD_OK
           && ciphertext_len == CIPHERTEXT_BYTES;
}

uint32_t run_workload(void)
{
    return run_encryption_workload(encrypt_packet, ASCON_AEAD_NONCE_BYTES);
}
