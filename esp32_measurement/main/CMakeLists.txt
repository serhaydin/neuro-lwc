get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "${REPO_ROOT}"
    PRIV_REQUIRES esp_driver_i2c esp_timer esp_driver_gpio esp_driver_uart
)

target_compile_definitions(${COMPONENT_LIB} PRIVATE EEG_UART_SEQUENCE_BYTES=2)