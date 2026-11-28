#include <stdio.h>
#include "eeg_payload.h"
#include <unistd.h>
#include <stdbool.h>
#include "aes_gcm.h"
#include "ascon_aead.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

_Static_assert(sizeof(eeg_payload) == 128,
               "EEG payload must be 128 bytes");

int run_ascon_tests(void);
int run_aes_gcm_tests(void);
int run_crypto_benchmark(void);

static void send_encrypted_eeg(int sock,
                               const struct sockaddr_in *destination,
                               bool use_aes)
{
    enum { HEADER_BYTES = 12 };

    /* Public key for this local test only. */
    static const uint8_t key[16] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };

    const char *name = use_aes ? "AES-GCM" : "Ascon";
    const size_t nonce_len = use_aes ? AES_GCM_NONCE_BYTES : ASCON_AEAD_NONCE_BYTES;
    const size_t tag_len = use_aes ? AES_GCM_TAG_BYTES : ASCON_AEAD_TAG_BYTES;

    /* Header: sequence 0 and timestamp 0.0. */
    uint8_t packet[HEADER_BYTES + ASCON_AEAD_NONCE_BYTES
                   + sizeof(eeg_payload) + ASCON_AEAD_TAG_BYTES] = {0};
    uint8_t *nonce = packet + HEADER_BYTES;
    uint8_t *ciphertext = nonce + nonce_len;
    size_t ciphertext_len = 0;

    esp_fill_random(nonce, nonce_len - 4);

    bool encrypted;
    if (use_aes) {
        encrypted = aes_gcm_encrypt(
            ciphertext, sizeof(eeg_payload) + tag_len, &ciphertext_len,
            eeg_payload, sizeof(eeg_payload), packet, HEADER_BYTES,
            key, nonce) == AES_GCM_OK;
    } else {
        encrypted = ascon_aead_encrypt(
            ciphertext, sizeof(eeg_payload) + tag_len, &ciphertext_len,
            eeg_payload, sizeof(eeg_payload), packet, HEADER_BYTES,
            key, nonce) == ASCON_AEAD_OK;
    }

    if (!encrypted) {
        printf("%s EEG encryption failed\n", name);
        return;
    }

    const size_t packet_len = HEADER_BYTES + nonce_len + ciphertext_len;
    const int sent = sendto(sock, packet, packet_len, 0,
                            (const struct sockaddr *)destination,
                            sizeof(*destination));
    if (sent < 0) {
        perror("sendto");
    } else {
        printf("%s: sent %d UDP bytes\n", name, sent);
    }
}

static void send_eeg_packet(void)
{
    struct sockaddr_in destination = {
        .sin_family = AF_INET,
        .sin_port = htons(65535),
    };
    if (inet_pton(AF_INET, "192.168.1.110", &destination.sin_addr) != 1) {
        puts("Invalid PC IPv4 address");
        return;
    }

    ESP_ERROR_CHECK(nvs_flash_init());
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect());

    const int sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        perror("socket");
        return;
    }

    send_encrypted_eeg(sock, &destination, false);
    send_encrypted_eeg(sock, &destination, true);
    close(sock);
}

void app_main(void)
{
    puts("\n=== Ascon-AEAD128 ===");
    const int ascon_result = run_ascon_tests();
    printf("Ascon test suite: %s\n", ascon_result == 0 ? "PASS" : "FAIL");

    puts("\n=== AES-128-GCM ===");
    const int aes_gcm_result = run_aes_gcm_tests();
    printf("AES-GCM test suite: %s\n", aes_gcm_result == 0 ? "PASS" : "FAIL");

    if (ascon_result == 0 && aes_gcm_result == 0) {
        puts("\n=== ESP32 benchmark ===");
        run_crypto_benchmark();
        send_eeg_packet();
    }
}