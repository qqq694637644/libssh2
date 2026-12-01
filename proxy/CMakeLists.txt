# SPDX-License-Identifier: BSD-3-Clause
cmake_minimum_required(VERSION 3.20)
project(proxy_transport LANGUAGES C CXX)
enable_testing()

add_library(proxy_policy STATIC common/config.cpp)
target_include_directories(proxy_policy PUBLIC common)
target_compile_features(proxy_policy PUBLIC cxx_std_17)

add_executable(proxy_policy_tests tests/policy_tests.cpp)
target_link_libraries(proxy_policy_tests PRIVATE proxy_policy)
add_test(NAME proxy_policy_tests COMMAND proxy_policy_tests)

option(PROXY_DEPENDENCY_PROBE "Build Windows SSH transport and integration targets" OFF)
if(PROXY_DEPENDENCY_PROBE)
  if(NOT WIN32)
    message(FATAL_ERROR "The proxy transport build currently requires Windows")
  endif()

  find_package(libssh CONFIG REQUIRED)
  if(TARGET ssh)
    set(PROXY_LIBSSH_TARGET ssh)
  elseif(TARGET libssh::ssh)
    set(PROXY_LIBSSH_TARGET libssh::ssh)
  elseif(TARGET ssh::ssh)
    set(PROXY_LIBSSH_TARGET ssh::ssh)
  else()
    message(FATAL_ERROR "No supported libssh CMake target found")
  endif()

  set(BUILD_SHARED_LIBS ON CACHE BOOL "" FORCE)
  set(BUILD_STATIC_LIBS ON CACHE BOOL "" FORCE)
  set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
  set(BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
  set(LIBSSH2_BUILD_DOCS OFF CACHE BOOL "" FORCE)
  set(LIBSSH2_DISABLE_INSTALL ON CACHE BOOL "" FORCE)
  set(CRYPTO_BACKEND WinCNG CACHE STRING "" FORCE)
  set(ENABLE_ECDSA_WINCNG ON CACHE BOOL "" FORCE)
  set(ENABLE_ZLIB_COMPRESSION OFF CACHE BOOL "" FORCE)
  add_subdirectory(.. libssh2)

  add_library(proxy_ssh2 STATIC common/ssh2_transport.cpp)
  target_include_directories(proxy_ssh2 PUBLIC common)
  target_compile_features(proxy_ssh2 PUBLIC cxx_std_17)
  target_link_libraries(proxy_ssh2 PUBLIC libssh2_static ws2_32)

  add_executable(proxy_client client/main.cpp)
  target_compile_features(proxy_client PRIVATE cxx_std_17)
  target_link_libraries(proxy_client PRIVATE proxy_policy proxy_ssh2 ws2_32)
  set_target_properties(proxy_client PROPERTIES OUTPUT_NAME client)

  add_executable(proxy_server server/main.cpp)
  target_compile_features(proxy_server PRIVATE cxx_std_17)
  target_link_libraries(proxy_server PRIVATE proxy_policy ${PROXY_LIBSSH_TARGET} ws2_32)
  set_target_properties(proxy_server PROPERTIES OUTPUT_NAME server)

  target_sources(libssh2_shared PRIVATE
    endpoint/endpoint.cpp
    common/config.cpp
    common/ssh2_transport.cpp)
  target_include_directories(libssh2_shared PRIVATE common endpoint)
  target_compile_features(libssh2_shared PRIVATE cxx_std_17)
  target_link_libraries(libssh2_shared PRIVATE ws2_32)

  add_executable(proxy_endpoint_host tests/endpoint_host.cpp)
  target_include_directories(proxy_endpoint_host PRIVATE endpoint)
  target_compile_features(proxy_endpoint_host PRIVATE cxx_std_17)
  target_link_libraries(proxy_endpoint_host PRIVATE ws2_32)
  set_target_properties(proxy_endpoint_host PROPERTIES OUTPUT_NAME endpoint_host)

  add_executable(proxy_dependency_probe tests/dependency_probe.cpp)
  target_link_libraries(proxy_dependency_probe PRIVATE libssh2_static ${PROXY_LIBSSH_TARGET})
  target_compile_features(proxy_dependency_probe PRIVATE cxx_std_17)
  add_test(NAME proxy_dependency_probe COMMAND proxy_dependency_probe)

  add_executable(proxy_auth_fixture tests/auth_fixture.cpp)
  target_link_libraries(proxy_auth_fixture PRIVATE libssh2_static ${PROXY_LIBSSH_TARGET} ws2_32)
  target_compile_features(proxy_auth_fixture PRIVATE cxx_std_17)
  add_test(NAME proxy_auth_fixture COMMAND proxy_auth_fixture)
  set_tests_properties(proxy_auth_fixture PROPERTIES TIMEOUT 45)
endif()
