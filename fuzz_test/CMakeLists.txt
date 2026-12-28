# Each fuzz target gets its own harness and input corpus. Add targets with
# add_waiwai_fuzz_target(<name> <harness.cpp> [sources...]).

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "waiwaiDPI fuzz targets require Clang with libFuzzer support")
endif()

set(FUZZ_RUNTIME 10 CACHE STRING
    "Maximum runtime in seconds for each fuzz target registered with ctest")

function(add_waiwai_fuzz_target target_name harness)
    add_executable(${target_name} ${harness} ${ARGN})
    target_include_directories(${target_name} PRIVATE "${PROJECT_SOURCE_DIR}/src")

    target_link_libraries(${target_name} PRIVATE
        waiwaiDPI::waiwaiDPI_options
        waiwaiDPI::waiwaiDPI_warnings
    )

    # Instrument the harness and the implementation sources compiled into this
    # target. The no-link variant lets the final link select the libFuzzer main.
    target_compile_options(${target_name} PRIVATE
        -fsanitize=fuzzer-no-link,address,undefined
        -fno-omit-frame-pointer
    )
    target_link_options(${target_name} PRIVATE
        -fsanitize=fuzzer,address,undefined
    )

    waiwaiDPI_configure_linker(${target_name})

#    if(BUILD_TESTING)
        set(corpus_source "${CMAKE_CURRENT_SOURCE_DIR}/corpus/${target_name}")
        set(corpus_build "${CMAKE_CURRENT_BINARY_DIR}/corpus/${target_name}")
        set(artifact_dir "${CMAKE_CURRENT_BINARY_DIR}/artifacts/${target_name}")
        set(dictionary "${CMAKE_CURRENT_SOURCE_DIR}/dictionaries/${target_name}.dict")

        set(fuzzer_args "-max_total_time=${FUZZ_RUNTIME}"
                        "-artifact_prefix=${artifact_dir}/")
        if(EXISTS "${dictionary}")
            list(APPEND fuzzer_args "-dict=${dictionary}")
        endif()
        if(EXISTS "${corpus_source}")
            file(MAKE_DIRECTORY "${corpus_build}")
            file(COPY "${corpus_source}/" DESTINATION "${corpus_build}")
            list(APPEND fuzzer_args "${corpus_build}")
        endif()

        add_test(NAME "${target_name}_run"
            COMMAND ${target_name} ${fuzzer_args})
#    endif()
endfunction()

add_waiwai_fuzz_target(fuzz_tester fuzz_me.cpp)
add_waiwai_fuzz_target(fuzz_parse_packet fuzz_parse_packet.cpp ../src/net/packet_view.cpp)
add_waiwai_fuzz_target(fuzz_parse_quic fuzz_parse_quic.cpp ../src/net/quic.cpp ../src/net/encrypt.cpp)
target_link_libraries(fuzz_parse_quic PRIVATE cryptopp::cryptopp)
add_waiwai_fuzz_target(
    fuzz_parse_payload_quic
    fuzz_parse_payload_quic.cpp
    ../src/net/quic.cpp
    ../src/net/encrypt.cpp
)
target_link_libraries(fuzz_parse_payload_quic PRIVATE cryptopp::cryptopp)
add_waiwai_fuzz_target(fuzz_parse_mss_opt fuzz_parse_mss_opt.cpp ../src/net/helper.cpp)
add_waiwai_fuzz_target(
    fuzz_http_classifier
    fuzz_http_classifier.cpp
    ../src/classify/tcp/http_classifier.cpp
)
add_waiwai_fuzz_target(
    fuzz_tls_classifier
    fuzz_tls_classifier.cpp
    ../src/classify/tcp/tls_classifier.cpp
)
add_waiwai_fuzz_target(
    fuzz_quic_classifier
    fuzz_quic_classifier.cpp
    ../src/classify/udp/quic_classifier.cpp
    ../src/net/quic.cpp
    ../src/net/encrypt.cpp
)
target_link_libraries(fuzz_quic_classifier PRIVATE cryptopp::cryptopp)
add_waiwai_fuzz_target(
    fuzz_fake_modifier
    fuzz_fake_modifier.cpp
    ../src/modify/common/fake.cpp
    ../src/modify/args.cpp
    ../src/modify/fooling.cpp
    ../src/net/checksum.cpp
    ../src/net/packet_view.cpp
)
target_link_libraries(fuzz_fake_modifier PRIVATE
    tomlplusplus
    spdlog::spdlog_header_only
)
target_compile_definitions(fuzz_fake_modifier PRIVATE SPDLOG_USE_STD_FORMAT)
add_waiwai_fuzz_target(
    fuzz_disorder_modifier
    fuzz_disorder_modifier.cpp
    ../src/modify/tcp/disorder.cpp
    ../src/modify/args.cpp
    ../src/modify/common.cpp
    ../src/modify/split.cpp
    ../src/modify/markers.cpp
    ../src/modify/fooling.cpp
    ../src/net/checksum.cpp
    ../src/net/packet_view.cpp
)
target_link_libraries(fuzz_disorder_modifier PRIVATE
    tomlplusplus
    spdlog::spdlog_header_only
    fmt::fmt-header-only
)
target_compile_definitions(fuzz_disorder_modifier PRIVATE SPDLOG_USE_STD_FORMAT)
add_waiwai_fuzz_target(
    fuzz_splitter_modifier
    fuzz_splitter_modifier.cpp
    ../src/modify/tcp/splitter.cpp
    ../src/modify/args.cpp
    ../src/modify/common.cpp
    ../src/modify/split.cpp
    ../src/modify/fooling.cpp
    ../src/net/checksum.cpp
    ../src/net/packet_view.cpp
)
target_link_libraries(fuzz_splitter_modifier PRIVATE
    tomlplusplus
    spdlog::spdlog_header_only
    fmt::fmt-header-only
)
target_compile_definitions(fuzz_splitter_modifier PRIVATE SPDLOG_USE_STD_FORMAT)
add_waiwai_fuzz_target(
    fuzz_hostfakesplit_modifier
    fuzz_hostfakesplit_modifier.cpp
    ../src/modify/tcp/hostfakesplit.cpp
    ../src/modify/args.cpp
    ../src/modify/split.cpp
    ../src/modify/fooling.cpp
    ../src/net/checksum.cpp
    ../src/net/packet_view.cpp
)
target_link_libraries(fuzz_hostfakesplit_modifier PRIVATE
    tomlplusplus
    spdlog::spdlog_header_only
    fmt::fmt-header-only
)
target_compile_definitions(fuzz_hostfakesplit_modifier PRIVATE SPDLOG_USE_STD_FORMAT)
