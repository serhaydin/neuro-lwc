get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

set(sources "main.c")
set(includes "${REPO_ROOT}")
set(requirements
    protocol_examples_common nvs_flash esp_netif esp_event
    esp_hw_support lwip esp_driver_uart esp_driver_gpio esp_timer heap
)

idf_build_get_property(EEG_MODE NEURO_EEG_MODE)

if(EEG_MODE STREQUAL "ascon")
    list(APPEND sources
        "${REPO_ROOT}/ascon_aead.c"
        "${REPO_ROOT}/third_party/ascon/ref/aead.c"
    )
    list(APPEND includes
        "${REPO_ROOT}/third_party/ascon/ref"
        "${REPO_ROOT}/third_party/ascon/include"
    )
elseif(EEG_MODE STREQUAL "aes-sw" OR EEG_MODE STREQUAL "aes-hw")
    list(APPEND sources "${REPO_ROOT}/aes_gcm.c")
    list(APPEND requirements mbedtls)
elseif(NOT EEG_MODE STREQUAL "baseline")
    message(FATAL_ERROR "Unknown EEG_MODE: ${EEG_MODE}")
endif()

idf_component_register(
    SRCS ${sources}
    INCLUDE_DIRS ${includes}
    PRIV_REQUIRES ${requirements}
)

string(TOUPPER "${EEG_MODE}" mode_macro)
string(REPLACE "-" "_" mode_macro "${mode_macro}")

target_compile_definitions(${COMPONENT_LIB} PRIVATE
    EEG_MODE_${mode_macro}=1
    EEG_MODE_NAME="${EEG_MODE}"
    EEG_UART_SEQUENCE_BYTES=2
)
