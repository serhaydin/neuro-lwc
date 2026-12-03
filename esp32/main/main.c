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
#include "eeg_benchmark_uart.h"

#if defined(CONFIG_HEAP_TRACING_STANDALONE) && !defined(EEG_MODE_BASELINE)
#define EEG_RAM_PILOT_ENABLED 1
#include "esp_heap_trace.h"
#endif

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
    EEG_UDP_HEADER_BYTES = 12,
    BENCHMARK_LATENCIES_PER_CHUNK = 48,
};

static struct {
    bool available;
    bool encrypted;
    bool trace_overflow;
    bool heap_bytes_complete;
    unsigned stack_used_bytes;
    size_t heap_allocations;
    size_t heap_allocated_bytes;
} ram_report;

#if defined(EEG_RAM_PILOT_ENABLED)

enum {
    RAM_PILOT_STACK_BYTES = 4096,
    RAM_PILOT_TRACE_RECORDS = 64,
};

static heap_trace_record_t ram_trace_records[RAM_PILOT_TRACE_RECORDS];

typedef struct {
    TaskHandle_t caller;
    bool encrypted;
    UBaseType_t min_free_stack_bytes;
} ram_pilot_result_t;

static void ram_pilot_task(void *arg)
{
    ram_pilot_result_t *result = arg;

    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);

        const uint8_t payload[EEG_WINDOW_BYTES] = {0};
    const uint8_t aad[EEG_UDP_HEADER_BYTES] = {0};
    const uint8_t nonce[EEG_NONCE_BYTES] = {0};
    uint8_t ciphertext[EEG_WINDOW_BYTES + EEG_TAG_BYTES];
    size_t ciphertext_size = 0;

    #if defined(EEG_MODE_ASCON)
        const uint8_t test_key[ASCON_AEAD_KEY_BYTES] = {0};
        const bool encrypted = ascon_aead_encrypt(
            ciphertext, sizeof(ciphertext), &ciphertext_size,
            payload, sizeof(payload), aad, sizeof(aad),
            test_key, nonce) == ASCON_AEAD_OK;
    #else
        const uint8_t test_key[AES_GCM_KEY_BYTES] = {0};
        const bool encrypted = aes_gcm_encrypt(
            ciphertext, sizeof(ciphertext), &ciphertext_size,
            payload, sizeof(payload), aad, sizeof(aad),
            test_key, nonce) == AES_GCM_OK;
    #endif

    result->encrypted = encrypted && ciphertext_size == sizeof(ciphertext);

    result->min_free_stack_bytes = uxTaskGetStackHighWaterMark(NULL);
    xTaskNotifyGive(result->caller);
    vTaskSuspend(NULL);
}

static void run_ram_pilot(void)
{
    ram_pilot_result_t result = {
        .caller = xTaskGetCurrentTaskHandle(),
    };
    TaskHandle_t worker = NULL;

    ESP_ERROR_CHECK(heap_trace_init_standalone(ram_trace_records,
                                               RAM_PILOT_TRACE_RECORDS));
    
    if (xTaskCreate(ram_pilot_task, "eeg_ram", RAM_PILOT_STACK_BYTES,
                    &result, 2, &worker) != pdPASS) {
        ESP_ERROR_CHECK(ESP_ERR_NO_MEM);
    }

    ESP_ERROR_CHECK(heap_trace_start(HEAP_TRACE_ALL));
    xTaskNotifyGive(worker);
    ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
    ESP_ERROR_CHECK(heap_trace_stop());
    vTaskDelete(worker);

    heap_trace_summary_t trace = {0};
    ESP_ERROR_CHECK(heap_trace_summary(&trace));

    ram_report.available = true;
    ram_report.encrypted = result.encrypted;
    ram_report.trace_overflow = trace.has_overflowed != 0;
    ram_report.stack_used_bytes =
        RAM_PILOT_STACK_BYTES - (unsigned)result.min_free_stack_bytes;
    ram_report.heap_allocations = trace.total_allocations;
    ram_report.heap_allocated_bytes = 0;
    ram_report.heap_bytes_complete =
        !ram_report.trace_overflow && trace.count == trace.total_allocations;

    for (size_t index = 0; index < trace.count; ++index) {
        heap_trace_record_t record;
        if (heap_trace_get(index, &record) != ESP_OK) {
            ram_report.heap_bytes_complete = false;
            break;
        }
        ram_report.heap_allocated_bytes += record.size;
    }

        printf("%s_ram: %s, task_stack_used_bytes=%u, "
           "heap_allocations=%zu, trace_overflow=%zu\n",
           EEG_MODE_NAME,
           result.encrypted ? "PASS" : "FAIL",
           RAM_PILOT_STACK_BYTES - (unsigned)result.min_free_stack_bytes,
           trace.total_allocations, trace.has_overflowed);

    if (trace.total_allocations != 0) {
        heap_trace_dump();
    }
}

#endif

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

static uint32_t read_be32(const uint8_t bytes[4])
{
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
           ((uint32_t)bytes[2] << 8) | bytes[3];
}

static bool read_uart_exact(uint8_t *data, size_t length, TickType_t timeout)
{
    return uart_read_bytes(UART_NUM_2, data, length, timeout) == (int)length;
}

static void send_report_datagram(int sock, const struct sockaddr_in *destination,
                                 const char *report, size_t length)
{
    if (sendto(sock, report, length, 0, (const struct sockaddr *)destination,
               sizeof(*destination)) != (int)length) {
        perror("sendto benchmark report");
    }
}

static void send_debug_stage(int sock, const struct sockaddr_in *destination,
                             const char *stage)
{
    char message[64];
    const int length = snprintf(message, sizeof(message), "BENCHDBG,%s", stage);
    if (length > 0 && (size_t)length < sizeof(message)) {
        send_report_datagram(sock, destination, message, (size_t)length);
    }
}

static void send_latency_chunk(int sock, const struct sockaddr_in *destination,
                               unsigned expected, unsigned first,
                               const int64_t *latencies, unsigned count)
{
    static char report[1280];
    int written = snprintf(report, sizeof(report), "BENCHL,%s,%u,%u",
                           EEG_MODE_NAME, expected, first);
    if (written < 0 || (size_t)written >= sizeof(report)) {
        puts("Invalid latency header");
        return;
    }

    size_t used = (size_t)written;
    for (unsigned index = 0; index < count; ++index) {
        written = snprintf(report + used, sizeof(report) - used,
                           ",%+020" PRId64, latencies[index]);
        if (written < 0 || (size_t)written >= sizeof(report) - used) {
            puts("Latency report did not fit");
            return;
        }
        used += (size_t)written;
    }
    send_report_datagram(sock, destination, report, used);
}

static void send_benchmark_summary(int sock, const struct sockaddr_in *destination,
                                   unsigned expected, unsigned uart_received,
                                   unsigned udp_sent, bool end_ok,
                                   size_t heap_before, size_t heap_after)
{
    char report[256];
    const int length = snprintf(
        report, sizeof(report),
        "BENCH3,%s,%u,%u,%u,%u,%zu,%zu,%u,%u,%u,%zu,%zu,%u",
        EEG_MODE_NAME, expected, uart_received, udp_sent, (unsigned)end_ok,
        heap_before, heap_after, (unsigned)ram_report.available,
        (unsigned)ram_report.encrypted, ram_report.stack_used_bytes,
        ram_report.heap_allocations, ram_report.heap_allocated_bytes,
        (unsigned)ram_report.heap_bytes_complete);
    if (length < 0 || (size_t)length >= sizeof(report)) {
        puts("Benchmark summary did not fit");
        return;
    }
    send_report_datagram(sock, destination, report, (size_t)length);
}

static void forward_uart_eeg(int sock, const struct sockaddr_in *destination)
{
        uint8_t start[8];
    uint32_t marker = 0;
    unsigned bytes_seen = 0;
    const int64_t deadline_us = esp_timer_get_time() + INT64_C(60000000);

    send_debug_stage(sock, destination, "WAIT_RUN1");

    while (marker != UINT32_C(0x52554E31)) {  // ASCII "RUN1"
        if (esp_timer_get_time() >= deadline_us) {
            send_debug_stage(sock, destination, "RUN1_TIMEOUT");
            return;
        }

        uint8_t byte;
        if (read_uart_exact(&byte, 1, pdMS_TO_TICKS(100))) {
            marker = (marker << 8) | byte;
            ++bytes_seen;
        }
    }

    if (!read_uart_exact(start + 4, 4, pdMS_TO_TICKS(1500))) {
        send_debug_stage(sock, destination, "RUN1_COUNT_TIMEOUT");
        return;
    }

    if (bytes_seen > 4) {
        send_debug_stage(sock, destination, "RUN1_RESYNC");
    }
    send_debug_stage(sock, destination, "RUN1_OK");

    const unsigned expected = read_be32(start + 4);
    if (expected == 0 || expected > UINT16_MAX + UINT32_C(1)) {
        puts("Invalid UART window count");
        return;
    }

    uint8_t frame[EEG_UART_HEADER_BYTES + EEG_WINDOW_BYTES];
    int64_t latencies[BENCHMARK_LATENCIES_PER_CHUNK];
    unsigned pending = 0;
    unsigned uart_received = 0;
    unsigned udp_sent = 0;
    bool end_ok = false;
    const TickType_t frame_timeout = pdMS_TO_TICKS(1500);
    const size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);

#if defined(EEG_MODE_BASELINE)
    const uint8_t *nonce_prefix = NULL;
#else
    uint8_t nonce_prefix[EEG_NONCE_BYTES - sizeof(uint32_t)];
    esp_fill_random(nonce_prefix, sizeof(nonce_prefix));
#endif

    while (true) {
        const size_t tag_bytes = 4;
        if (!read_uart_exact(frame, tag_bytes, frame_timeout)) {
            puts("UART timeout waiting for EEG or END1");
            break;
        }

        if (memcmp(frame, "END1", tag_bytes) == 0) {
            uint8_t end_count[4];
            end_ok = read_uart_exact(end_count, sizeof(end_count), frame_timeout) &&
                     read_be32(end_count) == expected && uart_received == expected;
            break;
        }

        if (uart_received >= expected || memcmp(frame, "EEG", 3) != 0 ||
                !read_uart_exact(frame + tag_bytes, sizeof(frame) - tag_bytes, frame_timeout) ||
                eeg_uart_read_sequence(frame) != uart_received) {
                                send_debug_stage(sock, destination, "INVALID_UART_FRAME");
            printf("Invalid UART frame at index %u\n", uart_received);
            break;
        }

        if (uart_received == 0) {
            ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 0));
        }
        if (send_eeg_window(sock, destination, uart_received,
                            frame + EEG_UART_HEADER_BYTES, nonce_prefix,
                            &latencies[pending])) {
            ++udp_sent;
        }
        ++uart_received;
        ++pending;

        if (pending == BENCHMARK_LATENCIES_PER_CHUNK && uart_received < expected) {
            send_latency_chunk(sock, destination, expected, uart_received - pending,
                               latencies, pending);
            pending = 0;
        }
    }

    ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 1));
    const size_t heap_after = heap_caps_get_free_size(MALLOC_CAP_8BIT);
    if (pending != 0) {
        send_latency_chunk(sock, destination, expected, uart_received - pending,
                           latencies, pending);
    }
    send_benchmark_summary(sock, destination, expected, uart_received, udp_sent,
                           end_ok, heap_before, heap_after);
    printf("%s: UART %u/%u, UDP %u/%u, END1 %s\n",
           EEG_MODE_NAME, uart_received, expected, udp_sent, expected,
           end_ok ? "OK" : "INVALID");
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
    puts("UART ready: waiting for RUN1");
    forward_uart_eeg(sock, &destination);
    close(sock);
}

void app_main(void)
{
    ESP_ERROR_CHECK(gpio_reset_pin(GPIO_NUM_18));
    ESP_ERROR_CHECK(gpio_set_direction(GPIO_NUM_18, GPIO_MODE_OUTPUT));
    ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 1));

    printf("EEG mode: %s\n", EEG_MODE_NAME);

    #if defined(EEG_RAM_PILOT_ENABLED)
    run_ram_pilot();
    #endif

    send_eeg_packet();
}
