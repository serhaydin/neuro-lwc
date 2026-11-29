#include "workload_encrypt.h"

#include "aes_gcm.h"

static bool encrypt_packet(uint8_t *ciphertext, const uint8_t *payload,
                           const uint8_t *aad, const uint8_t *test_key,
                           const uint8_t *nonce)
{
    size_t ciphertext_len = 0;
    return aes_gcm_encrypt(ciphertext, CIPHERTEXT_BYTES, &ciphertext_len,
                           payload, PAYLOAD_BYTES, aad, AAD_BYTES,
                           test_key, nonce) == AES_GCM_OK
           && ciphertext_len == CIPHERTEXT_BYTES;
}

uint32_t run_workload(void)
{
    return run_encryption_workload(encrypt_packet, AES_GCM_NONCE_BYTES);
}
