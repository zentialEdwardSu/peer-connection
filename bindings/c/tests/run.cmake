string(RANDOM LENGTH 16 token)
set(root "${CMAKE_CURRENT_BINARY_DIR}/test-peers-${token}")
file(MAKE_DIRECTORY "${root}")
execute_process(COMMAND "${CONSUMER}" "named-host" "named-client"
    WORKING_DIRECTORY "${root}" RESULT_VARIABLE result)
file(REMOVE_RECURSE "${root}")
if(NOT result STREQUAL "0")
    message(FATAL_ERROR "The C ABI consumer failed: ${result}")
endif()
