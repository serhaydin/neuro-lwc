#include "workload.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

uint32_t run_workload(void)
{
    vTaskDelay(pdMS_TO_TICKS(30000));
    return 0;
}
