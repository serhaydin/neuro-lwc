#include <stdint.h>
#include <stdio.h>
#include <inttypes.h>
#include "esp_timer.h"
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "esp_err.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "driver/uart.h"
#include <string.h>
#include "eeg_benchmark_uart.h"

static uint16_t ina219_read_register(i2c_master_dev_handle_t device,
                                    uint8_t reg)
{
    uint8_t bytes[2];
    ESP_ERROR_CHECK(i2c_master_transmit_receive(
        device, &reg, 1, bytes, sizeof(bytes), 100));

    return ((uint16_t)bytes[0] << 8) | bytes[1];
}

enum {
    USB_BATCH_WINDOWS = 16,
    USB_REFILL_WINDOWS = 8,
};

static void notify_eeg_tick(void *arg)
{
    xTaskNotifyGive((TaskHandle_t)arg);
}

static bool send_uart_marker(const char *tag, uint32_t count)
{
    uint8_t marker[8] = {
        tag[0], tag[1], tag[2], tag[3],
        (uint8_t)(count >> 24), (uint8_t)(count >> 16),
        (uint8_t)(count >> 8), (uint8_t)count,
    };
    return uart_write_bytes(UART_NUM_2, marker, sizeof(marker)) == (int)sizeof(marker);
}

static void stream_from_usb(void)
{
    uint8_t command[8];
    puts("EEG_READY");
    if (uart_read_bytes(UART_NUM_0, command, sizeof(command), portMAX_DELAY)
            != (int)sizeof(command) || memcmp(command, "EEG1", 4) != 0) {
        puts("EEG_ERROR,bad_start");
        return;
    }

    const uint32_t windows =
        ((uint32_t)command[4] << 24) | ((uint32_t)command[5] << 16) |
        ((uint32_t)command[6] << 8) | command[7];
    if (windows == 0 || windows > UINT16_MAX + UINT32_C(1)) {
        puts("EEG_ERROR,bad_window_count");
        return;
    }

    uint8_t frame[EEG_UART_HEADER_BYTES + EEG_WINDOW_BYTES];
    uint8_t *payload = frame + EEG_UART_HEADER_BYTES;
    uint32_t requested = windows < USB_BATCH_WINDOWS ? windows : USB_BATCH_WINDOWS;
    printf("EEG_PULL,%" PRIu32 "\n", requested);

    if (uart_read_bytes(UART_NUM_0, payload, EEG_WINDOW_BYTES, pdMS_TO_TICKS(5000))
            != EEG_WINDOW_BYTES) {
        puts("EEG_ERROR,no_initial_data");
        return;
    }
    if (!send_uart_marker("RUN1", windows)) {
        puts("EEG_ERROR,uart_start");
        return;
    }

    const esp_timer_create_args_t timer_args = {
        .callback = notify_eeg_tick,
        .arg = xTaskGetCurrentTaskHandle(),
        .dispatch_method = ESP_TIMER_TASK,
        .name = "eeg_uart_pace",
    };
    esp_timer_handle_t timer;
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &timer));
    ESP_ERROR_CHECK(esp_timer_start_periodic(timer, EEG_WINDOW_PERIOD_US));

    uint32_t sent = 0;
    while (sent < windows) {
        if (ulTaskNotifyTake(pdTRUE, portMAX_DELAY) != 1) {
            printf("EEG_ERROR,missed_tick,%" PRIu32 "\n", sent);
            break;
        }
        if (sent != 0 &&
                uart_read_bytes(UART_NUM_0, payload, EEG_WINDOW_BYTES, 0)
                    != EEG_WINDOW_BYTES) {
            printf("EEG_ERROR,usb_underrun,%" PRIu32 "\n", sent);
            break;
        }
        eeg_uart_write_header(frame, (uint16_t)sent);
        if (uart_write_bytes(UART_NUM_2, frame, sizeof(frame)) != (int)sizeof(frame)) {
            printf("EEG_ERROR,uart_write,%" PRIu32 "\n", sent);
            break;
        }
        ++sent;

        if (requested < windows && requested - sent <= USB_REFILL_WINDOWS) {
            const uint32_t remaining = windows - requested;
            const uint32_t refill = remaining < USB_BATCH_WINDOWS ? remaining : USB_BATCH_WINDOWS;
            printf("EEG_PULL,%" PRIu32 "\n", refill);
            requested += refill;
        }
    }

    ESP_ERROR_CHECK(esp_timer_stop(timer));
    ESP_ERROR_CHECK(esp_timer_delete(timer));
    if (!send_uart_marker("END1", sent)) {
        puts("EEG_ERROR,uart_end");
        return;
    }
    printf("EEG_DONE,%" PRIu32 ",%" PRIu32 "\n", sent, windows);
}

static void eeg_uart_tx_task(void *arg)
{
    (void)arg;
    stream_from_usb();
    vTaskDelete(NULL);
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
    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_2, 256, 0, 0, NULL, 0));
}


void app_main(void)
{
    ESP_ERROR_CHECK(gpio_set_direction(GPIO_NUM_18, GPIO_MODE_INPUT));
    ESP_ERROR_CHECK(gpio_set_pull_mode(GPIO_NUM_18, GPIO_PULLDOWN_ONLY));

    const i2c_master_bus_config_t bus_config = {
        .i2c_port = I2C_NUM_0,
        .sda_io_num = GPIO_NUM_21,
        .scl_io_num = GPIO_NUM_22,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };

    i2c_master_bus_handle_t bus;
    ESP_ERROR_CHECK(i2c_new_master_bus(&bus_config, &bus));

    const i2c_device_config_t device_config = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = 0x40,
        .scl_speed_hz = 100000,
    };

    i2c_master_dev_handle_t device;
    ESP_ERROR_CHECK(i2c_master_bus_add_device(bus, &device_config, &device));

    // Register 0x00: +/-40 mV shunt range, 128 shunt samples, continuous mode.
    const uint8_t config[] = {0x00, 0x21, 0xFF};
    ESP_ERROR_CHECK(i2c_master_transmit(device, config, sizeof(config), 100));
    vTaskDelay(pdMS_TO_TICKS(200));

        const int64_t start_us = esp_timer_get_time();
    TickType_t next_sample = xTaskGetTickCount();

    puts("elapsed_ms,bus_v,shunt_uv,current_ma,power_mw,idle_active");


    ESP_ERROR_CHECK(uart_driver_install(UART_NUM_0, 4096, 0, 0, NULL, 0));
    init_eeg_uart(17, UART_PIN_NO_CHANGE);

    if (xTaskCreate(eeg_uart_tx_task, "eeg_uart_tx", 4096, NULL, 2, NULL) != pdPASS) {
        ESP_ERROR_CHECK(ESP_ERR_NO_MEM);
    }

    while (true) {
        const int16_t shunt_raw = (int16_t)ina219_read_register(device, 0x01);
        const uint16_t bus_raw = ina219_read_register(device, 0x02);
        const int64_t elapsed_ms = (esp_timer_get_time() - start_us) / 1000;

        const int shunt_uv = shunt_raw * 10;
        const double current_ma = shunt_uv / 100.0;
        const double bus_v = (bus_raw >> 3) * 0.004;
        const double power_mw = bus_v * current_ma;

        printf("%" PRId64 ",%.3f,%d,%.2f,%.2f,%d\n",
            elapsed_ms, bus_v, shunt_uv, current_ma, power_mw,
            gpio_get_level(GPIO_NUM_18));

        vTaskDelayUntil(&next_sample, pdMS_TO_TICKS(100));
    }
}
