cmake_minimum_required(VERSION 3.24)
project(notelink_windows LANGUAGES C CXX)

# Ship the MSVC runtime inside each native binary so a clean Windows install does
# not require a separate Visual C++ Redistributable package.
if(MSVC)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

add_library(notelink_windows SHARED notelink_windows.cpp notelink_hotspot.cpp pt_wfd.cpp pt_wfd_platform.cpp)
target_compile_features(notelink_windows PRIVATE cxx_std_20)
target_compile_definitions(notelink_windows PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX NOTELINK_WINDOWS_EXPORTS)
target_link_libraries(notelink_windows PRIVATE windowsapp crypt32 ole32 oleaut32 wlanapi iphlpapi ws2_32 bcrypt advapi32)
set_target_properties(notelink_windows PROPERTIES OUTPUT_NAME "notelink_windows")

include(CTest)
if(BUILD_TESTING)
    set(WFD_TEST_SOURCE tests)
    add_executable(ble_inbox_test tests/ble_inbox_test.cpp)
    target_include_directories(ble_inbox_test PRIVATE .)
    target_compile_features(ble_inbox_test PRIVATE cxx_std_20)
    add_test(NAME ble_inbox COMMAND ble_inbox_test)
    add_executable(wfd_runtime_test pt_wfd.cpp
        ${WFD_TEST_SOURCE}/wfd_runtime_test.cpp ${WFD_TEST_SOURCE}/wfd_c_consumer.c)
    target_include_directories(wfd_runtime_test PRIVATE .)
    target_compile_features(wfd_runtime_test PRIVATE cxx_std_20)
    target_compile_definitions(wfd_runtime_test PRIVATE
        WIN32_LEAN_AND_MEAN NOMINMAX NOTELINK_WINDOWS_EXPORTS PT_WFD_FAKE_PLATFORM)
    add_test(NAME wfd_runtime COMMAND wfd_runtime_test)
    add_library(wfd_fake_native SHARED pt_wfd.cpp
        ${WFD_TEST_SOURCE}/wfd_runtime_test.cpp ${WFD_TEST_SOURCE}/wfd_c_consumer.c)
    target_include_directories(wfd_fake_native PRIVATE .)
    target_compile_features(wfd_fake_native PRIVATE cxx_std_20)
    target_compile_definitions(wfd_fake_native PRIVATE
        WIN32_LEAN_AND_MEAN NOMINMAX NOTELINK_WINDOWS_EXPORTS PT_WFD_FAKE_PLATFORM)
    add_executable(wfd_export_consumer ${WFD_TEST_SOURCE}/wfd_export_consumer.c)
    target_include_directories(wfd_export_consumer PRIVATE .)
    add_test(NAME wfd_exports COMMAND wfd_export_consumer $<TARGET_FILE:notelink_windows>)
    add_executable(wfd_journal_test pt_wfd_platform.cpp ${WFD_TEST_SOURCE}/wfd_journal_test.cpp)
    target_compile_features(wfd_journal_test PRIVATE cxx_std_20)
    target_compile_definitions(wfd_journal_test PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX PT_WFD_TEST_JOURNAL)
    target_link_libraries(wfd_journal_test PRIVATE windowsapp ole32 wlanapi iphlpapi ws2_32 bcrypt advapi32)
    add_test(NAME wfd_journal COMMAND wfd_journal_test)
    set_tests_properties(wfd_journal PROPERTIES ENVIRONMENT "LOCALAPPDATA=${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(ble_inbox wfd_runtime wfd_exports wfd_journal PROPERTIES TIMEOUT 20)
endif()
