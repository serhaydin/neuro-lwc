#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <stdbool.h>
#include "eeg_payload.h"
#include "aes_gcm.h"
#include "ascon_aead.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"
#include <string.h>
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/uart.h"
#include "esp_err.h"
#include "driver/gpio.h"

_Static_assert(sizeof(eeg_payload) == 128,
               "EEG payload must be 128 bytes");

int run_ascon_tests(void);
int run_aes_gcm_tests(void);
int run_crypto_benchmark(void);

static void init_eeg_uart(int tx_pin, int rx_pin)
{
    const uart_config_t config = {
        .baud_rate = 115200,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };

    ESP_ERROR_CHECK(uart_param_config(UART_NUM_2, &config));
    ESP_ERROR_CHECK(uart_set_pin(UART_NUM_2, tx_pin, rx_pin,
                                UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_2, 1024, 0, 0, NULL, 0));
}

static bool send_encrypted_eeg(int sock,
                               const struct sockaddr_in *destination,
                               bool use_aes,
                               uint32_t sequence,
                               const uint8_t *payload,
                               const uint8_t *nonce_prefix)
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

    const uint32_t sequence_be = htonl(sequence);
    memcpy(packet, &sequence_be, sizeof(sequence_be));
    memcpy(nonce, nonce_prefix, nonce_len - sizeof(sequence_be));
    memcpy(nonce + nonce_len - sizeof(sequence_be),&sequence_be, sizeof(sequence_be));

    bool encrypted;
    if (use_aes) {
        encrypted = aes_gcm_encrypt(
            ciphertext, sizeof(eeg_payload) + tag_len, &ciphertext_len,
            payload, sizeof(eeg_payload), packet, HEADER_BYTES,
            key, nonce) == AES_GCM_OK;
    } else {
        encrypted = ascon_aead_encrypt(
            ciphertext, sizeof(eeg_payload) + tag_len, &ciphertext_len,
            payload, sizeof(eeg_payload), packet, HEADER_BYTES,
            key, nonce) == ASCON_AEAD_OK;
    }

    if (!encrypted) {
        printf("%s EEG encryption failed\n", name);
        return false;
    }

    const size_t packet_len = HEADER_BYTES + nonce_len + ciphertext_len;
    const int sent = sendto(sock, packet, packet_len, 0,
                            (const struct sockaddr *)destination,
                            sizeof(*destination));
    if (sent < 0) {
        perror("sendto");
    }

    return sent == (int)packet_len;
}

enum {
    EEG_WINDOWS_PER_RUN = 80,
    EEG_UART_HEADER_BYTES = 4,
    EEG_TOTAL_FRAMES = 2 * EEG_WINDOWS_PER_RUN,
};

static bool read_eeg_frame(uint8_t *frame, size_t frame_bytes,
                           unsigned expected_index)
{
    size_t received = 0;

    if (expected_index == 0) {
    uint32_t header = 0;
    unsigned scanned = 0;

    do {
            uint8_t byte;
            if (uart_read_bytes(UART_NUM_2, &byte, 1,
                                pdMS_TO_TICKS(30000)) != 1) {
                puts("UART timeout waiting for EEG frame 0");
                return false;
            }

            header = (header << 8) | byte;
            ++scanned;
        } while (header != UINT32_C(0x45454700));  // 'E', 'E', 'G', 0

        memcpy(frame, "EEG", 3);
        frame[3] = 0;
        received = 4;
        printf("UART synced to frame 0, skipped %u bytes\n", scanned - 4);
    }

    while (received < frame_bytes) {

        const int count = uart_read_bytes(
            UART_NUM_2, frame + received, frame_bytes - received, pdMS_TO_TICKS(1500));

        if (count <= 0) {
            printf("UART read failed at frame %u\n", expected_index);
            return false;
        }
        received += (size_t)count;
    }

    if (memcmp(frame, "EEG", 3) != 0 || frame[3] != expected_index) {
        printf("Invalid UART frame at index %u\n", expected_index);
        return false;
    }
    return true;
}

static void forward_uart_eeg(int sock, const struct sockaddr_in *destination)
{
    uint8_t frame[EEG_UART_HEADER_BYTES + sizeof(eeg_payload)];
    uint8_t nonce_prefix[ASCON_AEAD_NONCE_BYTES - sizeof(uint32_t)];

    unsigned udp_sent = 0;

    for (unsigned index = 0; index < EEG_TOTAL_FRAMES; ++index) {
        if (!read_eeg_frame(frame, sizeof(frame), index)) {
            return;
        }

        if (index == 0) {
            ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 0));
        }

        const bool use_aes = index >= EEG_WINDOWS_PER_RUN;
        const uint32_t sequence = index % EEG_WINDOWS_PER_RUN;

        if (sequence == 0) {
            esp_fill_random(nonce_prefix, sizeof(nonce_prefix));
        }

        if (send_encrypted_eeg(sock, destination, use_aes, sequence, frame + EEG_UART_HEADER_BYTES, nonce_prefix)) {
                ++udp_sent;
        }
    }
    printf("UDP accepted locally: %u/%u\n",
       udp_sent, (unsigned)EEG_TOTAL_FRAMES);

    ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 1));
    if (udp_sent != EEG_TOTAL_FRAMES) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 0));
    }
    puts("UART EEG frames received: 160/160");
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

    init_eeg_uart(UART_PIN_NO_CHANGE, 16);
    ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 1));
    puts("UART ready: start the measurement ESP32");
    forward_uart_eeg(sock, &destination);
    close(sock);
}

void app_main(void)
{
    ESP_ERROR_CHECK(gpio_reset_pin(GPIO_NUM_18));
    ESP_ERROR_CHECK(gpio_set_direction(GPIO_NUM_18, GPIO_MODE_OUTPUT));
    ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 0));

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