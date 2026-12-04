cmake_minimum_required(VERSION 3.16)

set(BENCHMARK_MODE "baseline" CACHE STRING "ESP32 benchmark workload")
set_property(CACHE BENCHMARK_MODE PROPERTY STRINGS baseline ascon aes-gcm)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
idf_build_set_property(NEURO_BENCHMARK_MODE "${BENCHMARK_MODE}")
project(neuro_lwc_benchmark)
