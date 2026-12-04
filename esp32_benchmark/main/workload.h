#ifndef ESP32_BENCHMARK_WORKLOAD_H
#define ESP32_BENCHMARK_WORKLOAD_H

#include <stdint.h>

#define BENCHMARK_PACKET_COUNT UINT32_C(150000)

uint32_t run_workload(void);

#endif
