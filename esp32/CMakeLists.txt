# The following lines of boilerplate have to be in your project's
# CMakeLists in this exact order for cmake to work correctly
cmake_minimum_required(VERSION 3.16)

set(EXTRA_COMPONENT_DIRS
    "$ENV{IDF_PATH}/examples/common_components/protocol_examples_common")

set(EEG_MODE "baseline" CACHE STRING "EEG streaming mode")
set_property(CACHE EEG_MODE PROPERTY STRINGS baseline ascon aes-sw aes-hw)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# "Trim" the build. Include the minimal set of components, main, and anything it depends on.
idf_build_set_property(MINIMAL_BUILD ON)
idf_build_set_property(NEURO_EEG_MODE "${EEG_MODE}")
project(neuro_lwc_esp32)
