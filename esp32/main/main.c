#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
#include <stdbool.h>
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "lwip/sockets.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"
#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/uart.h"
#include "esp_err.h"
#include "driver/gpio.h"
#include "sdkconfig.h"
#include <inttypes.h>
#include "esp_timer.h"
#include "esp_heap_caps.h"

#if defined(EEG_MODE_ASCON)
#include "ascon_aead.h"
#define EEG_NONCE_BYTES ASCON_AEAD_NONCE_BYTES
#define EEG_TAG_BYTES ASCON_AEAD_TAG_BYTES
#elif defined(EEG_MODE_AES_SW) || defined(EEG_MODE_AES_HW)
#include "aes_gcm.h"
#define EEG_NONCE_BYTES AES_GCM_NONCE_BYTES
#define EEG_TAG_BYTES AES_GCM_TAG_BYTES
#else
#define EEG_NONCE_BYTES 0
#define EEG_TAG_BYTES 0
#endif

#if defined(EEG_MODE_AES_SW) && defined(CONFIG_MBEDTLS_HARDWARE_AES)
#error "aes-sw requires CONFIG_MBEDTLS_HARDWARE_AES to be disabled"
#endif

#if defined(EEG_MODE_AES_HW) && !defined(CONFIG_MBEDTLS_HARDWARE_AES)
#error "aes-hw requires CONFIG_MBEDTLS_HARDWARE_AES to be enabled"
#endif

enum {
    EEG_WINDOW_BYTES = 128,
    EEG_WINDOWS_PER_RUN = 80,
    EEG_UART_HEADER_BYTES = 4,
    EEG_UDP_HEADER_BYTES = 12,
};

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

static bool send_eeg_window(int sock, const struct sockaddr_in *destination,
                            uint32_t sequence, const uint8_t *payload,
                            const uint8_t *nonce_prefix,
                            int64_t *encrypt_us)
{
    *encrypt_us = -1;

    uint8_t packet[EEG_UDP_HEADER_BYTES + EEG_NONCE_BYTES +
                   EEG_WINDOW_BYTES + EEG_TAG_BYTES] = {0};

    const uint32_t sequence_be = htonl(sequence);
    memcpy(packet, &sequence_be, sizeof(sequence_be));

#if defined(EEG_MODE_BASELINE)
    (void)nonce_prefix;
    memcpy(packet + EEG_UDP_HEADER_BYTES, payload, EEG_WINDOW_BYTES);
    const size_t packet_size = sizeof(packet);
#else
    static const uint8_t test_key[16] = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
    };

    const size_t prefix_size = EEG_NONCE_BYTES - sizeof(sequence_be);
    uint8_t *nonce = packet + EEG_UDP_HEADER_BYTES;
    uint8_t *ciphertext = nonce + EEG_NONCE_BYTES;
    size_t ciphertext_size = 0;

    memcpy(nonce, nonce_prefix, prefix_size);
    memcpy(nonce + prefix_size, &sequence_be, sizeof(sequence_be));



const int64_t encrypt_start_us = esp_timer_get_time();

#if defined(EEG_MODE_ASCON)
    const bool encrypted = ascon_aead_encrypt(
        ciphertext, EEG_WINDOW_BYTES + EEG_TAG_BYTES, &ciphertext_size,
        payload, EEG_WINDOW_BYTES, packet, EEG_UDP_HEADER_BYTES,
        test_key, nonce) == ASCON_AEAD_OK;
#else
    const bool encrypted = aes_gcm_encrypt(
        ciphertext, EEG_WINDOW_BYTES + EEG_TAG_BYTES, &ciphertext_size,
        payload, EEG_WINDOW_BYTES, packet, EEG_UDP_HEADER_BYTES,
        test_key, nonce) == AES_GCM_OK;
#endif
const int64_t elapsed_us = esp_timer_get_time() - encrypt_start_us;
    if (!encrypted) {
        printf("Encryption failed at frame %lu\n", (unsigned long)sequence);
        return false;
    }
*encrypt_us = elapsed_us;
    const size_t packet_size =
        EEG_UDP_HEADER_BYTES + EEG_NONCE_BYTES + ciphertext_size;
#endif

    const int sent = sendto(sock, packet, packet_size, 0,
                            (const struct sockaddr *)destination,
                            sizeof(*destination));
    if (sent < 0) {
        perror("sendto");
    }
    return sent == (int)packet_size;
}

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
    uint8_t frame[EEG_UART_HEADER_BYTES + EEG_WINDOW_BYTES];
    unsigned udp_sent = 0;
    int64_t encrypt_us[EEG_WINDOWS_PER_RUN];
    const size_t heap_before_bytes = heap_caps_get_free_size(MALLOC_CAP_8BIT);

#if defined(EEG_MODE_BASELINE)
    const uint8_t *nonce_prefix = NULL;
#else
    uint8_t nonce_prefix[EEG_NONCE_BYTES - sizeof(uint32_t)];
    esp_fill_random(nonce_prefix, sizeof(nonce_prefix));
#endif

    for (unsigned index = 0; index < EEG_WINDOWS_PER_RUN; ++index) {
        if (!read_eeg_frame(frame, sizeof(frame), index)) {
            return;
        }

        if (index == 0) {
            ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 0));
        }

        if (send_eeg_window(sock, destination, index,
                    frame + EEG_UART_HEADER_BYTES, nonce_prefix,
                    &encrypt_us[index])) {
            ++udp_sent;
        }
    }

    ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 1));
    const size_t heap_after_bytes = heap_caps_get_free_size(MALLOC_CAP_8BIT);

    puts("mode,sequence,encrypt_us");
    for (unsigned index = 0; index < EEG_WINDOWS_PER_RUN; ++index) {
        printf("%s,%u,%" PRId64 "\n", EEG_MODE_NAME, index, encrypt_us[index]);
    }

    puts("mode,heap_before_bytes,heap_after_bytes");
    printf("%s,%zu,%zu\n", EEG_MODE_NAME, heap_before_bytes, heap_after_bytes);
    printf("%s: UART EEG frames received: %u/%u\n",
           EEG_MODE_NAME, (unsigned)EEG_WINDOWS_PER_RUN,
           (unsigned)EEG_WINDOWS_PER_RUN);
    printf("%s: UDP accepted locally: %u/%u\n",
           EEG_MODE_NAME, udp_sent, (unsigned)EEG_WINDOWS_PER_RUN);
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

    printf("EEG mode: %s\n", EEG_MODE_NAME);
send_eeg_packet();

}