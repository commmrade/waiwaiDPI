add_executable(main main.cpp
        classify/classifier.hpp
        sys/nfq.hpp
        sys/nfq.cpp
        conntrack/conn_tracker.hpp
        classify/classifier.cpp
        conntrack/conn_tracker.cpp
        net/protocol.hpp
        net/consts.hpp
        net/packet_view.hpp
        net/packet_view.cpp
        classify/tcp/http_classifier.cpp
        classify/tcp/http_classifier.hpp
        classify/tcp/tls_classifier.cpp
        classify/tcp/tls_classifier.hpp
        modify/modifier.hpp
        net/checksum.cpp
        net/checksum.hpp
        modify/modifier.cpp
        util/hash.hpp
        config/profile.cpp
        config/profile.hpp
        modify/args.hpp
        modify/tcp/splitter.cpp
        modify/tcp/splitter.hpp
        modify/split.cpp
        modify/split.hpp
        sys/iface.hpp
        sys/iface.cpp
        modify/tcp/disorder.cpp
        modify/tcp/disorder.hpp
        modify/args.cpp
        modify/common.cpp
        modify/common.hpp
        modify/markers.cpp
        modify/markers.hpp
        util/safespan.hpp
        modify/udp/udplen.cpp
        modify/udp/udplen.hpp
        classify/udp/quic_classifier.cpp
        classify/udp/quic_classifier.hpp
        conntrack/reassembler.cpp
        conntrack/reassembler.hpp
        net/quic.cpp
        net/quic.hpp
        net/encrypt.cpp
        net/encrypt.hpp
        modify/common/fake.cpp
        modify/common/fake.hpp
        modify/fooling.cpp
        modify/fooling.hpp
        net/ip.hpp
        sys/firewall/firewall.cpp
        sys/firewall/firewall.hpp
        net/helper.cpp
        net/helper.hpp
        modify/tcp/hostfakesplit.cpp
        modify/tcp/hostfakesplit.hpp
)

target_include_directories(main PUBLIC ${MNL_INCLUDE_DIRS} ${NETFILTER_QUEUE_INCLUDE_DIRS})
target_link_libraries(
  main
  PRIVATE waiwaiDPI::waiwaiDPI_options
          waiwaiDPI::waiwaiDPI_warnings
          spdlog::spdlog
          lefticus::tools
          argh
          tomlplusplus
          cryptopp::cryptopp
          ${NETFILTER_QUEUE_LIBRARIES}
          ${MNL_LIBRARIES}
)

if(waiwaiDPI_ENABLE_NFTABLES)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(LIBNFTNL REQUIRED IMPORTED_TARGET libnftnl)
    target_sources(main PRIVATE
            sys/firewall/nftables.cpp
            sys/firewall/nftables.hpp
    )
    target_link_libraries(main PRIVATE PkgConfig::LIBNFTNL)
    target_compile_definitions(main PRIVATE WAIWAIDPI_ENABLE_NFTABLES)
endif()

if(waiwaiDPI_ENABLE_IPTABLES)
    target_sources(main PRIVATE
            sys/firewall/iptables.cpp
            sys/firewall/iptables.hpp
    )
    target_compile_definitions(main PRIVATE WAIWAIDPI_ENABLE_IPTABLES)
endif()

target_compile_definitions(main PRIVATE
        $<IF:$<CONFIG:Debug>,SPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_TRACE,SPDLOG_ACTIVE_LEVEL=SPDLOG_LEVEL_INFO>
)

waiwaiDPI_configure_linker(main)

target_include_directories(main PRIVATE "${CMAKE_BINARY_DIR}/configured_files/include" "${CMAKE_SOURCE_DIR}/src")
