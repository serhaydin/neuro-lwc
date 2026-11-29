#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>

#include "driver/gpio.h"
#include "esp_err.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "workload.h"

#define MEASUREMENT_PIN GPIO_NUM_18

void app_main(void)
{
    const gpio_config_t marker_config = {
        .pin_bit_mask = UINT64_C(1) << MEASUREMENT_PIN,
        .mode = GPIO_MODE_OUTPUT,
    };

    ESP_ERROR_CHECK(gpio_config(&marker_config));
    ESP_ERROR_CHECK(gpio_set_level(MEASUREMENT_PIN, 0));

    printf("%s: measurement starts in 5 seconds\n", BENCHMARK_NAME);
    vTaskDelay(pdMS_TO_TICKS(5000));

    ESP_ERROR_CHECK(gpio_set_level(MEASUREMENT_PIN, 1));
    const int64_t start_us = esp_timer_get_time();

    const uint32_t completed = run_workload();

    const int64_t elapsed_us = esp_timer_get_time() - start_us;
    ESP_ERROR_CHECK(gpio_set_level(MEASUREMENT_PIN, 0));

    printf("%s %s: packets=%" PRIu32 "/%" PRIu32 ", elapsed_us=%" PRId64 "\n",
           BENCHMARK_NAME, completed == BENCHMARK_EXPECTED_PACKETS ? "PASS" : "FAIL",
           completed, (uint32_t)BENCHMARK_EXPECTED_PACKETS, elapsed_us);
}
