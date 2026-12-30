cmake_minimum_required(VERSION 3.15...3.23)

project(CmakeConfigPackageTests 
  VERSION ${PROJECT_VERSION}
  LANGUAGES CXX)

# ---- Test as standalone project the exported config package ----

if(PROJECT_IS_TOP_LEVEL OR TEST_INSTALLED_VERSION)
  enable_testing()

  find_package(waiwaiDPI CONFIG REQUIRED) # for intro, project_options, ...

  if(NOT TARGET waiwaiDPI_options)
    message(FATAL_ERROR "Required config package not found!")
    return() # be strictly paranoid for Template Janitor github action! CK
  endif()
endif()

# ---- Dependencies ----

include(${Catch2_SOURCE_DIR}/extras/Catch.cmake)

# Provide a simple smoke test to make sure that the CLI works and can display a --help message
add_test(NAME cli.has_help COMMAND intro --help)

# CMake-script regression tests for cmake/Sanitizers.cmake (issue #141).
add_test(
  NAME cmake.sanitizers.apple_excludes_leak
  COMMAND ${CMAKE_COMMAND} -P
          ${CMAKE_CURRENT_SOURCE_DIR}/cmake/test_sanitizers_apple_excludes_leak.cmake)
add_test(
  NAME cmake.sanitizers.non_apple_includes_leak
  COMMAND ${CMAKE_COMMAND} -P
          ${CMAKE_CURRENT_SOURCE_DIR}/cmake/test_sanitizers_non_apple_includes_leak.cmake)

# Provide a test to verify that the version being reported from the application
# matches the version given to CMake. This will be important once you package
# your program. Real world shows that this is the kind of simple mistake that is easy
# to make, but also easy to test for.
add_test(NAME cli.version_matches COMMAND intro --version)
set_tests_properties(cli.version_matches PROPERTIES PASS_REGULAR_EXPRESSION "${PROJECT_VERSION}")

add_executable(tests
        http_classifier_tests.cpp
        tls_classifier_tests.cpp
        common.hpp
        ../src/classify/classifier.cpp
        ../src/conntrack/conn_tracker.cpp
        ../src/net/packet_view.cpp
        ../src/classify/tcp/http_classifier.cpp
        ../src/classify/tcp/tls_classifier.cpp
        ../src/net/checksum.cpp
        ../src/modify/modifier.cpp
        ../src/modify/tcp/splitter.cpp
        ../src/modify/tcp/disorder.cpp
        ../src/modify/split.cpp
        ../src/sys/nfq.cpp
        ../src/modify/args.cpp
        tcp_state_tests.cpp
        reassembler_tests.cpp
        mss_option_tests.cpp
        ipv6_tests.cpp
        ../src/modify/common.cpp
        ../src/modify/common/fake.cpp
        ../src/modify/markers.cpp
        splitter_general_tests.cpp
        ../src/sys/iface.cpp
        splitter_tls_tests.cpp
        splitter_common.hpp
        splitter_http_tests.cpp
        disorder_general_tests.cpp
        disorder_common.hpp
        quic_test.cpp
        ../src/conntrack/reassembler.cpp
        ../src/net/encrypt.cpp
        ../src/net/quic.cpp
        ../src/net/quic.hpp
        ../src/classify/udp/quic_classifier.cpp
        ../src/modify/fooling.cpp
        ../src/modify/tcp/hostfakesplit.cpp
        hostfakesplit_tests.cpp
        fake_modifier_tests.cpp
        quic_classifier_tests.cpp
        ../src/net/helper.cpp
)

target_include_directories(tests PRIVATE "${CMAKE_SOURCE_DIR}/src")
target_compile_definitions(tests PRIVATE TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

target_link_libraries(
  tests
  PRIVATE waiwaiDPI::waiwaiDPI_warnings
          waiwaiDPI::waiwaiDPI_options
          spdlog::spdlog
          tomlplusplus
          ${MNL_LIBRARIES}
          ${NETFILTER_QUEUE_LIBRARIES}
          Catch2::Catch2WithMain
          cryptopp::cryptopp
)

target_compile_definitions(tests PRIVATE
        TEST_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")

waiwaiDPI_configure_linker(tests)

if(WIN32 AND BUILD_SHARED_LIBS)
  add_custom_command(
    TARGET tests
    PRE_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_RUNTIME_DLLS:tests> $<TARGET_FILE_DIR:tests>
    COMMAND_EXPAND_LISTS)
endif()

# automatically discover tests that are defined in catch based test files you can modify the unittests. Set TEST_PREFIX
# to whatever you want, or use different for different binaries
catch_discover_tests(
  tests
  TEST_PREFIX
  "unittests."
  REPORTER
  XML
  OUTPUT_DIR
  .
  OUTPUT_PREFIX
  "unittests."
  OUTPUT_SUFFIX
  .xml)

