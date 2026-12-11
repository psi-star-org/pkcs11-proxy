cmake_minimum_required (VERSION 3.16)

project (pkcs11 C)

set(VERSION "1.0.0")

set(PKCS11_COMMON_SRCS gck-rpc-message.c gck-rpc-mechanism.c gck-rpc-attributes.c gck-rpc-util.c egg-buffer.c gck-rpc-tls-psk.c)
set(PKCS11_PROXY_SRCS gck-rpc-module.c ${PKCS11_COMMON_SRCS})
set(PKCS11_DAEMON_SRCS gck-rpc-daemon-standalone.c gck-rpc-dispatch.c ${PKCS11_COMMON_SRCS})

# Uncomment for a debug build
#set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -O0 -ggdb")

# Search OpenSSL
if (APPLE)
    set(ENV{PKG_CONFIG_PATH} "/usr/local/opt/openssl/lib/pkgconfig/:$ENV{PKG_CONFIG_PATH}")
endif()

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
option(ENABLE_SECCOMP "Enable the historical daemon syscall filter" OFF)
if(ENABLE_SECCOMP)
    find_path(SECCOMP_INCLUDE_DIR seccomp.h)
    find_library(SECCOMP_LIBRARY seccomp)
    if(NOT SECCOMP_INCLUDE_DIR OR NOT SECCOMP_LIBRARY)
        message(FATAL_ERROR "ENABLE_SECCOMP requires libseccomp development files")
    endif()
    add_definitions(-DSECCOMP)
    include_directories(${SECCOMP_INCLUDE_DIR})
endif()

add_definitions(-Wall)
add_library(pkcs11-proxy SHARED ${PKCS11_PROXY_SRCS})

# Disable console when building Win32 binary in release mode
if (WIN32)
  if("${CMAKE_BUILD_TYPE}" MATCHES "^Rel.*")
    set(GUI_TYPE WIN32)
  endif()
endif()

add_executable (pkcs11-daemon ${GUI_TYPE} ${PKCS11_DAEMON_SRCS})

set_target_properties(pkcs11-proxy PROPERTIES VERSION 0.1 SOVERSION 0)

if (WIN32)
  include_directories("ext/include")

  add_library(dl STATIC IMPORTED)
  set_property(TARGET dl PROPERTY
               IMPORTED_LOCATION ${CMAKE_SOURCE_DIR}/ext/lib/libdl.a)
  target_link_libraries (pkcs11-daemon ws2_32)
  target_link_libraries (pkcs11-proxy ws2_32)
endif (WIN32)

target_link_libraries (pkcs11-proxy Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
target_link_libraries (pkcs11-daemon ${CMAKE_DL_LIBS} Threads::Threads OpenSSL::SSL OpenSSL::Crypto)
if(ENABLE_SECCOMP)
    target_link_libraries(pkcs11-daemon ${SECCOMP_LIBRARY})
endif()

include(GNUInstallDirs)
install(TARGETS pkcs11-proxy pkcs11-daemon
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES NOTICE COPYING.LIB COPYING pkcs11/pkcs11.h
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/pkcs11-proxy)
include(CTest)
if(BUILD_TESTING)
    add_subdirectory(tests)
endif()

set(CPACK_PACKAGE_VERSION ${VERSION})
set(CPACK_GENERATOR "RPM")
set(CPACK_PACKAGE_NAME "pkcs11_proxy")
set(CPACK_PACKAGE_RELEASE 1)
set(CPACK_RPM_PACKAGE_RELEASE 1)
set(CPACK_PACKAGE_DESCRIPTION_SUMMARY "PKCS#11 Proxy")
set(CPACK_PACKAGE_CONTACT "Jon Scobie")
set(CPACK_PACKAGE_VENDOR "Callsign Inc")
set(CPACK_RPM_PACKAGE_LICENSE "GPL v2")
set(CPACK_RPM_PACKAGE_AUTOREQPROV " no")
set(CPACK_PACKAGE_DESCRIPTION_FILE, "${CMAKE_CURRENT_BINARY_DIR}/USAGE")
set(CPACK_PACKAGING_INSTALL_PREFIX ${CMAKE_INSTALL_PREFIX})
set(CPACK_PACKAGE_FILE_NAME "${CPACK_PACKAGE_NAME}-${CPACK_PACKAGE_VERSION}-${CPACK_PACKAGE_RELEASE}.${CMAKE_SYSTEM_PROCESSOR}")
set(CPACK_RPM_EXCLUDE_FROM_AUTO_FILELIST_ADDITION "/usr/local;/usr/local/lib;/usr/local/bin")
set(CPACK_SOURCE_GENERATOR "RPM")
include(CPack)
