cmake_minimum_required(VERSION 3.20)
project(peer_connection_consumer LANGUAGES C)

set(PEER_CARGO_OUTPUT "" CACHE PATH "Absolute path to the Cargo profile output directory")
add_library(peer_connection SHARED IMPORTED)
if(WIN32)
    set_target_properties(peer_connection PROPERTIES
        IMPORTED_IMPLIB "${PEER_CARGO_OUTPUT}/peer_connection.dll.lib"
        IMPORTED_LOCATION "${PEER_CARGO_OUTPUT}/peer_connection.dll")
elseif(APPLE)
    set_target_properties(peer_connection PROPERTIES
        IMPORTED_LOCATION "${PEER_CARGO_OUTPUT}/libpeer_connection.dylib")
else()
    set_target_properties(peer_connection PROPERTIES
        IMPORTED_LOCATION "${PEER_CARGO_OUTPUT}/libpeer_connection.so")
endif()

add_executable(peer_connection_consumer consumer.c)
target_compile_features(peer_connection_consumer PRIVATE c_std_11)
target_include_directories(peer_connection_consumer PRIVATE "../include")
target_link_libraries(peer_connection_consumer PRIVATE peer_connection)
if(MSVC)
    target_compile_options(peer_connection_consumer PRIVATE /W4 /WX)
else()
    target_compile_options(peer_connection_consumer PRIVATE -Wall -Wextra -Wpedantic -Werror)
endif()
if(WIN32)
    add_custom_command(TARGET peer_connection_consumer POST_BUILD
        COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "$<TARGET_FILE:peer_connection>" "$<TARGET_FILE_DIR:peer_connection_consumer>")
endif()

enable_testing()
add_test(NAME peer_connection_consumer
    COMMAND "${CMAKE_COMMAND}" "-DCONSUMER=$<TARGET_FILE:peer_connection_consumer>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/run.cmake")
set_tests_properties(peer_connection_consumer PROPERTIES TIMEOUT 60)
