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
#include "freertos/queue.h"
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

static QueueHandle_t eeg_uart_events;

typedef struct {
    unsigned frame_errors;
    unsigned fifo_overflows;
    unsigned buffer_full;
} eeg_uart_errors_t;

static void collect_uart_errors(eeg_uart_errors_t *errors)
{
    uart_event_t event;
    while (xQueueReceive(eeg_uart_events, &event, 0) == pdTRUE) {
        switch (event.type) {
        case UART_FRAME_ERR: ++errors->frame_errors; break;
        case UART_FIFO_OVF: ++errors->fifo_overflows; break;
        case UART_BUFFER_FULL: ++errors->buffer_full; break;
        default: break;
        }
    }
}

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
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_2, 1024, 0, 32, &eeg_uart_events, 0));
    // Leave room in the RX FIFO for incoming bytes while the interrupt is pending.
    ESP_ERROR_CHECK(uart_set_rx_full_threshold(UART_NUM_2, 32));
}

// Keep the original ciphertext and timing reports until the PC acknowledges receipt.
// Each message starts with EGR1, a per-run identifier, and a message number.
enum { DELIVERY_HEADER = 12, DATA_SLOTS = 32, REPORT_SLOTS = 4 };
typedef struct {
    uint8_t *wire;
    size_t length;
    int64_t last_attempt;
    bool data_awaiting_first_send;
} delivery_slot_t;
static delivery_slot_t delivery[DATA_SLOTS + REPORT_SLOTS];
static uint8_t data_wire[DATA_SLOTS][DELIVERY_HEADER + EEG_UDP_HEADER_BYTES +
                                     EEG_NONCE_BYTES + EEG_WINDOW_BYTES + EEG_TAG_BYTES];
static uint8_t report_wire[REPORT_SLOTS][DELIVERY_HEADER + 1280];
static uint32_t delivery_session, next_message;
static unsigned next_data_slot, next_report_slot;
static unsigned udp_sent, retry_attempts, unacknowledged_evictions;

static bool transmit_slot(int sock, const struct sockaddr_in *destination, delivery_slot_t *slot)
{
    slot->last_attempt = esp_timer_get_time();
    const bool sent = sendto(sock, slot->wire, slot->length, 0,
                             (const struct sockaddr *)destination,
                             sizeof(*destination)) == (int)slot->length;
    if (sent && slot->data_awaiting_first_send) {
        ++udp_sent;
        slot->data_awaiting_first_send = false;
    }
    return sent;
}

static void service_delivery(int sock, const struct sockaddr_in *destination)
{
    uint8_t ack[DELIVERY_HEADER + 1];
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    int n;
    while ((n = recvfrom(sock, ack, sizeof(ack), MSG_DONTWAIT,
                         (struct sockaddr *)&peer, &peer_len)) >= 0) {
        if (n != DELIVERY_HEADER || memcmp(ack, "EGA1", 4) != 0 ||
            peer.sin_addr.s_addr != destination->sin_addr.s_addr ||
            peer.sin_port != destination->sin_port) continue;
        for (unsigned i = 0; i < DATA_SLOTS + REPORT_SLOTS; ++i) {
            if (delivery[i].length && memcmp(delivery[i].wire + 4, ack + 4, 8) == 0) {
                delivery[i].length = 0;
                break;
            }
        }
    }
    const int64_t now = esp_timer_get_time();
    for (unsigned i = 0; i < DATA_SLOTS + REPORT_SLOTS; ++i) {
        if (delivery[i].length && now - delivery[i].last_attempt >= 125000) {
            ++retry_attempts;
            transmit_slot(sock, destination, &delivery[i]);
        }
    }
}

static bool send_tracked(int sock, const struct sockaddr_in *destination,
                         const void *payload, size_t length, bool report)
{
    unsigned index;
    uint8_t *wire;
    if (report) {
        index = next_report_slot++ % REPORT_SLOTS;
        wire = report_wire[index];
        index += DATA_SLOTS;
    } else {
        index = next_data_slot++ % DATA_SLOTS;
        wire = data_wire[index];
    }
    uint32_t message = htonl(next_message++);
    if (delivery[index].length) ++unacknowledged_evictions;
    delivery[index].data_awaiting_first_send = !report;
    memcpy(wire, "EGR1", 4);
    memcpy(wire + 4, &delivery_session, 4);
    memcpy(wire + 8, &message, 4);
    memcpy(wire + DELIVERY_HEADER, payload, length);
    delivery[index].wire = wire;
    delivery[index].length = DELIVERY_HEADER + length;
    return transmit_slot(sock, destination, &delivery[index]);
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

    return send_tracked(sock, destination, packet, packet_size, false);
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
    send_tracked(sock, destination, report, used, true);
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
    send_tracked(sock, destination, report, (size_t)length, true);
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
    bool end_ok = false;
    const TickType_t frame_timeout = pdMS_TO_TICKS(1500);
    const size_t heap_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);

#if defined(EEG_MODE_BASELINE)
    const uint8_t *nonce_prefix = NULL;
#else
    uint8_t nonce_prefix[EEG_NONCE_BYTES - sizeof(uint32_t)];
    esp_fill_random(nonce_prefix, sizeof(nonce_prefix));
#endif

    eeg_uart_errors_t uart_errors = {0};
    collect_uart_errors(&uart_errors);
    uart_errors = (eeg_uart_errors_t){0};
    char detail[96] = "";
    delivery_session = htonl(esp_random());
    while (true) {
        service_delivery(sock, destination);
        collect_uart_errors(&uart_errors);
        const size_t tag_bytes = 4;
        const int tag_read = uart_read_bytes(UART_NUM_2, frame, tag_bytes, frame_timeout);
        if (tag_read != (int)tag_bytes) {
            snprintf(detail, sizeof(detail), "UART_TAG_SHORT,read=%d/4", tag_read);
            break;
        }

        if (memcmp(frame, "END1", tag_bytes) == 0) {
            uint8_t end_count[4];
            const int n = uart_read_bytes(UART_NUM_2, end_count, sizeof(end_count), frame_timeout);
            if (n != (int)sizeof(end_count)) {
                snprintf(detail, sizeof(detail), "UART_END_SHORT,read=%d/4", n);
            } else {
                const uint32_t count = read_be32(end_count);
                end_ok = count == expected && uart_received == expected;
                if (!end_ok) {
                    snprintf(detail, sizeof(detail), "UART_END_COUNT,marker=%" PRIu32 ",expected=%u",
                             count, expected);
                }
            }
            break;
        }

        if (uart_received >= expected || memcmp(frame, "EEG", 3) != 0) {
            snprintf(detail, sizeof(detail), "%s,hex=%02X%02X%02X%02X",
                     uart_received >= expected ? "UART_EXPECTED_END" : "UART_BAD_HEADER",
                     (unsigned)frame[0], (unsigned)frame[1], (unsigned)frame[2], (unsigned)frame[3]);
            break;
        }
        const size_t remaining = sizeof(frame) - tag_bytes;
        const int body_read = uart_read_bytes(UART_NUM_2, frame + tag_bytes, remaining, frame_timeout);
        if (body_read != (int)remaining) {
            snprintf(detail, sizeof(detail), "UART_BODY_SHORT,read=%d/%zu", body_read, remaining);
            break;
        }
        const unsigned sequence = eeg_uart_read_sequence(frame);
        if (sequence != uart_received) {
            snprintf(detail, sizeof(detail), "UART_BAD_SEQUENCE,got=%u", sequence);
            break;
        }

        if (uart_received == 0) {
            ESP_ERROR_CHECK(gpio_set_level(GPIO_NUM_18, 0));
        }
        send_eeg_window(sock, destination, uart_received,
                        frame + EEG_UART_HEADER_BYTES, nonce_prefix, &latencies[pending]);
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
    collect_uart_errors(&uart_errors);
    char diagnostic[208];
    const int length = snprintf(diagnostic, sizeof(diagnostic),
        "BENCHDBG,%s,seq=%u,frame_err=%u,fifo_ovf=%u,buf_full=%u",
        end_ok ? "UART_END_OK" : detail, uart_received, uart_errors.frame_errors,
        uart_errors.fifo_overflows, uart_errors.buffer_full);
    if (length > 0 && (size_t)length < sizeof(diagnostic)) {
        send_report_datagram(sock, destination, diagnostic, (size_t)length);
    }
    if (pending != 0) {
        send_latency_chunk(sock, destination, expected, uart_received - pending,
                           latencies, pending);
    }
    // Allow the last data packet a retry before snapshotting the unique send count.
    const int64_t data_until = esp_timer_get_time() + 500000;
    while (udp_sent < uart_received && esp_timer_get_time() < data_until) {
        service_delivery(sock, destination);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    char delivery_stats[55];
    snprintf(delivery_stats, sizeof(delivery_stats), "UDP_RETRIES=%u,EVICTED=%u",
             retry_attempts, unacknowledged_evictions);
    send_debug_stage(sock, destination, delivery_stats);
    send_benchmark_summary(sock, destination, expected, uart_received, udp_sent,
                           end_ok, heap_before, heap_after);
    const int64_t retry_until = esp_timer_get_time() + 2000000;
    while (esp_timer_get_time() < retry_until) {
        service_delivery(sock, destination);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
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
