get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

idf_component_register(
    SRCS
        "main.c"
        "${REPO_ROOT}/ascon_aead.c"
        "${REPO_ROOT}/test_ascon.c"
        "${REPO_ROOT}/third_party/ascon/ref/aead.c"
        "${REPO_ROOT}/aes_gcm.c"
        "${REPO_ROOT}/test_aes_gcm.c"
        "${REPO_ROOT}/benchmark_crypto.c"
    INCLUDE_DIRS
        "${REPO_ROOT}"
        "${REPO_ROOT}/third_party/ascon/ref"
        "${REPO_ROOT}/third_party/ascon/include"
    EMBED_FILES "${REPO_ROOT}/data/raw/eeg_stream_80.bin"
    PRIV_REQUIRES
        mbedtls esp_timer protocol_examples_common
        nvs_flash esp_netif esp_event esp_hw_support lwip
        esp_driver_uart
)

set_source_files_properties("${REPO_ROOT}/test_ascon.c" PROPERTIES
    COMPILE_DEFINITIONS "main=run_ascon_tests"
)

set_source_files_properties("${REPO_ROOT}/test_aes_gcm.c" PROPERTIES
    COMPILE_DEFINITIONS "main=run_aes_gcm_tests"
)

set_source_files_properties("${REPO_ROOT}/benchmark_crypto.c" PROPERTIES
    COMPILE_DEFINITIONS "main=run_crypto_benchmark"
)