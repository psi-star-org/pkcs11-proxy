add_executable(test-mechanism test-mechanism.c
    ../gck-rpc-mechanism.c ../gck-rpc-attributes.c ../gck-rpc-message.c ../egg-buffer.c ../gck-rpc-util.c)
target_include_directories(test-mechanism PRIVATE ..)
target_link_libraries(test-mechanism PRIVATE OpenSSL::SSL)
add_test(NAME mechanism-wire COMMAND test-mechanism)
add_executable(test-attributes test-attributes.c
    ../gck-rpc-attributes.c ../gck-rpc-message.c ../egg-buffer.c ../gck-rpc-util.c)
target_include_directories(test-attributes PRIVATE ..)
target_link_libraries(test-attributes PRIVATE OpenSSL::SSL)
add_test(NAME attribute-wire COMMAND test-attributes)
add_executable(pkcs11-proxy-test pkcs11-proxy-test.c)
target_include_directories(pkcs11-proxy-test PRIVATE ..)
target_compile_definitions(pkcs11-proxy-test PRIVATE
    DEFAULT_PROXY_MODULE="${CMAKE_INSTALL_FULL_LIBDIR}/libpkcs11-proxy.so")
target_link_libraries(pkcs11-proxy-test ${CMAKE_DL_LIBS})
install(TARGETS pkcs11-proxy-test RUNTIME DESTINATION ${CMAKE_INSTALL_LIBEXECDIR})
find_package(Python3 COMPONENTS Interpreter REQUIRED)
add_library(mock-pkcs11 MODULE mock-module.c)
target_include_directories(mock-pkcs11 PRIVATE ..)
add_executable(test-rpc test-rpc.c)
target_include_directories(test-rpc PRIVATE ..)
target_link_libraries(test-rpc ${CMAKE_DL_LIBS})
add_test(NAME rpc-socket COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/run-socket-tests.py
    $<TARGET_FILE:pkcs11-daemon> $<TARGET_FILE:mock-pkcs11>
    $<TARGET_FILE:test-rpc> $<TARGET_FILE:pkcs11-proxy>
    ${PROJECT_SOURCE_DIR}/gck-rpc-private.h ${CMAKE_CURRENT_BINARY_DIR})
set_tests_properties(rpc-socket PROPERTIES TIMEOUT 60)
add_test(NAME softhsm-socket COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/run-softhsm-test.py
    $<TARGET_FILE:pkcs11-daemon> $<TARGET_FILE:pkcs11-proxy-test> $<TARGET_FILE:pkcs11-proxy>)
set_tests_properties(softhsm-socket PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 200)
