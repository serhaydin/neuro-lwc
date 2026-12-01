get_filename_component(REPO_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)

idf_component_register(
    SRCS "main.c"
    EMBED_FILES "${REPO_ROOT}/data/raw/eeg_stream_80.bin"
    PRIV_REQUIRES esp_driver_i2c esp_timer esp_driver_gpio esp_driver_uart
)