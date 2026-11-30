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

_Static_assert(sizeof(eeg_payload) == 128,
               "EEG payload must be 128 bytes");

int run_ascon_tests(void);
int run_aes_gcm_tests(void);
int run_crypto_benchmark(void);

extern const uint8_t eeg_stream_80_start[]
    __asm__("_binary_eeg_stream_80_bin_start");

extern const uint8_t eeg_stream_80_end[]
    __asm__("_binary_eeg_stream_80_bin_end");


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
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_2, 256, 0, 0, NULL, 0));
}

static void send_encrypted_eeg(int sock,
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
        return;
    }

    const size_t packet_len = HEADER_BYTES + nonce_len + ciphertext_len;
    const int sent = sendto(sock, packet, packet_len, 0,
                            (const struct sockaddr *)destination,
                            sizeof(*destination));
    if (sent < 0) {
        perror("sendto");
    }
}

static void notify_eeg_tick(void *arg)
{
    xTaskNotifyGive((TaskHandle_t)arg);
}

static void send_eeg_stream(int sock,
                            const struct sockaddr_in *destination,
                            bool use_aes)
{
    const char *name = use_aes ? "AES-GCM" : "Ascon";
    uint8_t nonce_prefix[ASCON_AEAD_NONCE_BYTES - sizeof(uint32_t)];
    esp_fill_random(nonce_prefix, sizeof(nonce_prefix));

    const esp_timer_create_args_t timer_args = {
        .callback = notify_eeg_tick,
        .arg = xTaskGetCurrentTaskHandle(),
        .dispatch_method = ESP_TIMER_TASK,
        .name = "eeg_pace",
    };
    esp_timer_handle_t timer;

    printf("%s: starting 80-window stream\n", name);
    ulTaskNotifyTake(pdTRUE, 0);
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &timer));
    ESP_ERROR_CHECK(esp_timer_start_periodic(timer, 62500));

    for (uint32_t seq = 0; seq < 80; ++seq) {
        ulTaskNotifyTake(pdFALSE, portMAX_DELAY);

        const uint8_t *window =
            eeg_stream_80_start + seq * sizeof(eeg_payload);
        send_encrypted_eeg(sock, destination, use_aes, seq, window, nonce_prefix);
    }

    ESP_ERROR_CHECK(esp_timer_stop(timer));
    ESP_ERROR_CHECK(esp_timer_delete(timer));
    printf("%s: finished processing 80 windows\n", name);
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

    send_eeg_stream(sock, &destination, false);  /* Ascon */
    send_eeg_stream(sock, &destination, true);   /* AES-GCM */
    close(sock);
}

static void run_eeg_uart_test(void)
{
    init_eeg_uart(UART_PIN_NO_CHANGE, 16);

    char line[32];
    size_t length = 0;

    while (1) {
        char byte;
        if (uart_read_bytes(UART_NUM_2, &byte, 1, portMAX_DELAY) != 1) {
            continue;
        }

        if (byte == '\n') {
            line[length] = '\0';
            if (strcmp(line, "EEG_TEST") == 0) {
                puts("RX: EEG_TEST");
            }
            length = 0;
        } else if (length < sizeof(line) - 1) {
            line[length++] = byte;
        }
    }
}

void app_main(void)
{

    run_eeg_uart_test();

    const size_t eeg_stream_bytes =
    (uintptr_t)eeg_stream_80_end - (uintptr_t)eeg_stream_80_start;

    if (eeg_stream_bytes != 80u * sizeof(eeg_payload)) {
        printf("FAIL: unexpected EEG stream size: %zu bytes\n", eeg_stream_bytes);
        return;
    }

    printf("EEG stream: %zu bytes, %zu windows\n",
        eeg_stream_bytes, eeg_stream_bytes / sizeof(eeg_payload));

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