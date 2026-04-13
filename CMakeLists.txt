cmake_minimum_required(VERSION 4.2)
project(ts_skip_mod_hash C)

set(CMAKE_C_STANDARD 99)

if(CMAKE_C_COMPILER_ID STREQUAL "GNU" OR CMAKE_C_COMPILER_ID MATCHES "Clang")
    set(CMAKE_C_FLAGS_RELEASE "${CMAKE_C_FLAGS_RELEASE} -Os -fno-ident -fno-asynchronous-unwind-tables")
    set(CMAKE_SHARED_LINKER_FLAGS_RELEASE "${CMAKE_SHARED_LINKER_FLAGS_RELEASE} -s -Wl,--gc-sections")
endif()

add_library(ts_skip_mod_hash SHARED library.c)

set_target_properties(ts_skip_mod_hash PROPERTIES PREFIX "")
target_link_libraries(ts_skip_mod_hash PRIVATE psapi)
