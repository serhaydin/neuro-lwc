get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
idf_build_get_property(benchmark_mode NEURO_BENCHMARK_MODE)

set(benchmark_sources "main.c")
set(benchmark_includes ".")
set(benchmark_requires esp_driver_gpio esp_timer)
set(expected_packets BENCHMARK_PACKET_COUNT)

if(benchmark_mode STREQUAL "baseline")
    list(APPEND benchmark_sources "workload_baseline.c")
    set(expected_packets 0)
elseif(benchmark_mode STREQUAL "ascon")
    list(APPEND benchmark_sources
        "workload_encrypt.c"
        "workload_ascon.c"
        "${REPO_ROOT}/ascon_aead.c"
        "${REPO_ROOT}/third_party/ascon/ref/aead.c"
    )
    list(APPEND benchmark_includes
        "${REPO_ROOT}"
        "${REPO_ROOT}/third_party/ascon/ref"
        "${REPO_ROOT}/third_party/ascon/include"
    )
elseif(benchmark_mode STREQUAL "aes-gcm")
    list(APPEND benchmark_sources
        "workload_encrypt.c"
        "workload_aes_gcm.c"
        "${REPO_ROOT}/aes_gcm.c"
    )
    list(APPEND benchmark_includes "${REPO_ROOT}")
    list(APPEND benchmark_requires mbedtls)
else()
    message(FATAL_ERROR "Unknown BENCHMARK_MODE: ${benchmark_mode}")
endif()

idf_component_register(
    SRCS ${benchmark_sources}
    PRIV_INCLUDE_DIRS ${benchmark_includes}
    PRIV_REQUIRES ${benchmark_requires}
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    BENCHMARK_NAME="${benchmark_mode}"
    BENCHMARK_EXPECTED_PACKETS=${expected_packets}
)
