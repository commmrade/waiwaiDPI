#include "conntrack/conn_tracker.hpp"
#include "net/checksum.hpp"
#include "net/packet_view.hpp"
#include "modify/fooling.hpp"

#include <arpa/inet.h>
#include <algorithm>
#include <array>
#include <catch2/catch_all.hpp>
#include <cstring>
#include <vector>

namespace {

void append_bytes(std::vector<std::uint8_t>& packet, const void* data, const std::size_t size)
{
    const auto* begin = static_cast<const std::uint8_t*>(data);
    packet.insert(packet.end(), begin, begin + size);
}

std::vector<std::uint8_t> make_ipv6_tcp_packet(const bool with_extensions = false)
{
    constexpr std::array<std::uint8_t, 2> payload{'v', '6'};
    constexpr std::size_t EXTENSION_BYTES = 16;

    ip6_hdr ip{};
    ip.ip6_vfc = 0x60;
    ip.ip6_plen = htons(static_cast<std::uint16_t>(sizeof(tcphdr) + payload.size()
        + (with_extensions ? EXTENSION_BYTES : 0)));
    ip.ip6_nxt = with_extensions ? IPPROTO_HOPOPTS : IPPROTO_TCP;
    ip.ip6_hlim = 64;
    REQUIRE(inet_pton(AF_INET6, "2001:db8::1", &ip.ip6_src) == 1);
    REQUIRE(inet_pton(AF_INET6, "2001:db8::2", &ip.ip6_dst) == 1);

    std::vector<std::uint8_t> packet;
    append_bytes(packet, &ip, sizeof(ip));

    if (with_extensions) {
        // Hop-by-Hop options followed by a Destination Options header.
        const std::array<std::uint8_t, EXTENSION_BYTES> extensions{
            IPPROTO_DSTOPTS, 0, 0, 0, 0, 0, 0, 0,
            IPPROTO_TCP, 0, 0, 0, 0, 0, 0, 0,
        };
        append_bytes(packet, extensions.data(), extensions.size());
    }

    tcphdr tcp{};
    tcp.source = htons(12345);
    tcp.dest = htons(443);
    tcp.seq = htonl(0x01020304);
    tcp.doff = sizeof(tcphdr) / 4;
    tcp.syn = 1;
    tcp.window = htons(4096);
    append_bytes(packet, &tcp, sizeof(tcp));
    append_bytes(packet, payload.data(), payload.size());
    return packet;
}

std::vector<std::uint8_t> make_ipv6_udp_packet()
{
    constexpr std::array<std::uint8_t, 3> payload{0xde, 0xad, 0xbe};

    ip6_hdr ip{};
    ip.ip6_vfc = 0x60;
    ip.ip6_plen = htons(static_cast<std::uint16_t>(sizeof(udphdr) + payload.size()));
    ip.ip6_nxt = IPPROTO_UDP;
    ip.ip6_hlim = 32;
    REQUIRE(inet_pton(AF_INET6, "2001:db8:1::10", &ip.ip6_src) == 1);
    REQUIRE(inet_pton(AF_INET6, "2001:db8:1::20", &ip.ip6_dst) == 1);

    std::vector<std::uint8_t> packet;
    append_bytes(packet, &ip, sizeof(ip));

    udphdr udp{};
    udp.source = htons(5353);
    udp.dest = htons(53);
    udp.len = htons(static_cast<std::uint16_t>(sizeof(udp) + payload.size()));
    append_bytes(packet, &udp, sizeof(udp));
    append_bytes(packet, payload.data(), payload.size());
    return packet;
}

FlowKey flow_key(const PacketView& view)
{
    const auto* ip = std::get<const ip6_hdr*>(view.network.hdr);
    return {
        .net_proto = ETH_P_IPV6,
        .src = IpAddr::from_v6(ip->ip6_src.s6_addr),
        .dst = IpAddr::from_v6(ip->ip6_dst.s6_addr),
        .sport = view.get_source_port(),
        .dport = view.get_dest_port(),
        .ts_proto = view.transport.proto,
    };
}

}// namespace

TEST_CASE("IPv6 TCP packet parsing", "[ipv6][packet_view]")
{
    const auto bytes = make_ipv6_tcp_packet();
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);

    REQUIRE(view.network.proto == ETH_P_IPV6);
    REQUIRE(std::holds_alternative<const ip6_hdr*>(view.network.hdr));
    REQUIRE(view.transport.proto == IPPROTO_TCP);
    REQUIRE(view.transport.offset == sizeof(ip6_hdr));
    REQUIRE(view.get_source_port() == 12345);
    REQUIRE(view.get_dest_port() == 443);
    REQUIRE(view.get_seq() == 0x01020304);
    REQUIRE(std::ranges::equal(view.payload, std::span<const std::uint8_t>{bytes}.last(2)));
}

TEST_CASE("IPv6 extension headers are skipped when locating TCP", "[ipv6][packet_view]")
{
    const auto bytes = make_ipv6_tcp_packet(true);
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);

    REQUIRE(view.transport.proto == IPPROTO_TCP);
    REQUIRE(view.transport.offset == sizeof(ip6_hdr) + 16);
    REQUIRE(view.get_source_port() == 12345);
    REQUIRE(view.payload.size() == 2);
}

TEST_CASE("IPv6 UDP packet parsing", "[ipv6][packet_view]")
{
    const auto bytes = make_ipv6_udp_packet();
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);

    REQUIRE(view.transport.proto == IPPROTO_UDP);
    REQUIRE(view.transport.offset == sizeof(ip6_hdr));
    REQUIRE(view.get_source_port() == 5353);
    REQUIRE(view.get_dest_port() == 53);
    REQUIRE(std::ranges::equal(view.payload, std::span<const std::uint8_t>{bytes}.last(3)));
}

TEST_CASE("IPv6 packet parsing rejects truncated base and extension headers", "[ipv6][packet_view]")
{
    auto packet = make_ipv6_tcp_packet();
    packet.resize(sizeof(ip6_hdr) - 1);
    REQUIRE_THROWS(parse_packet_view(packet, ETH_P_IPV6));

    packet = make_ipv6_tcp_packet(true);
    packet.resize(sizeof(ip6_hdr) + 2);
    REQUIRE_THROWS(parse_packet_view(packet, ETH_P_IPV6));
}

TEST_CASE("IPv6 Packet conversion preserves header metadata and payload", "[ipv6][packet_view]")
{
    auto bytes = make_ipv6_tcp_packet();
    auto view = parse_packet_view(bytes, ETH_P_IPV6);
    view.packet_id = 77;

    const auto packet = create_packet(view);
    const auto round_trip = parse_packet_view(packet);

    REQUIRE(packet.action.packet_id == 77);
    REQUIRE(packet.action.action == PacketAction::Action::ACCEPT);
    REQUIRE(round_trip.network.proto == ETH_P_IPV6);
    REQUIRE(round_trip.transport.offset == sizeof(ip6_hdr));
    REQUIRE(std::ranges::equal(round_trip.payload, view.payload));
}

TEST_CASE("IPv6 packet reconstruction updates the payload length", "[ipv6][packet_view]")
{
    const auto bytes = make_ipv6_tcp_packet();
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);
    constexpr std::array<std::uint8_t, 5> payload{1, 2, 3, 4, 5};

    const auto packet = create_packet_from(view, payload);
    const auto* ip = static_cast<const ip6_hdr*>(packet.network_hdr());

    REQUIRE(ntohs(ip->ip6_plen) == packet.packet.size() - sizeof(ip6_hdr));
    REQUIRE(std::ranges::equal(parse_packet_view(packet).payload, payload));
}

TEST_CASE("IPv6 TCP checksum uses the IPv6 pseudo-header", "[ipv6][checksum]")
{
    auto bytes = make_ipv6_tcp_packet();
    auto view = parse_packet_view(bytes, ETH_P_IPV6);

    // Independent checksum vector for 2001:db8::1 -> 2001:db8::2,
    // TCP 12345 -> 443, sequence 0x01020304, SYN, window 4096, payload "v6".
    REQUIRE(calc_transport_checksum(view) == htons(0x983b));

    auto packet = create_packet(view);
    calc_packet_checksum(packet);
    REQUIRE(static_cast<const tcphdr*>(packet.transport_hdr())->check == htons(0x983b));
}

TEST_CASE("IPv6 UDP checksum includes the IPv6 pseudo-header", "[ipv6][checksum]")
{
    const auto bytes = make_ipv6_udp_packet();
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);

    // Independent checksum vector for the fixed addresses and UDP bytes built above.
    REQUIRE(calc_transport_checksum(view) == htons(0xf267));
}

TEST_CASE("IPv6 TCP sequence modification recalculates its checksum", "[ipv6][modifier]")
{
    const auto bytes = make_ipv6_tcp_packet();
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);
    std::vector<Packet> packets{create_packet(view)};

    fooling::sequence_offset(packets, 17);

    const auto modified = parse_packet_view(packets.front());
    REQUIRE(modified.get_seq() == 0x01020315);
    REQUIRE(std::get<const tcphdr*>(modified.transport.hdr)->check
        == calc_transport_checksum(modified));
}

TEST_CASE("IPv6 flow keys distinguish addresses and reuse matching flows", "[ipv6][conntrack]")
{
    const auto first_bytes = make_ipv6_tcp_packet();
    const auto first_view = parse_packet_view(first_bytes, ETH_P_IPV6);
    auto second_bytes = first_bytes;
    auto* second_ip = reinterpret_cast<ip6_hdr*>(second_bytes.data());
    REQUIRE(inet_pton(AF_INET6, "2001:db8::3", &second_ip->ip6_dst) == 1);
    const auto second_view = parse_packet_view(second_bytes, ETH_P_IPV6);

    ConnTracker tracker;
    const auto* first_conn = tracker.get_conn(flow_key(first_view));
    const auto* same_conn = tracker.get_conn(flow_key(first_view));
    const auto* second_conn = tracker.get_conn(flow_key(second_view));

    REQUIRE(first_conn == same_conn);
    REQUIRE(first_conn != second_conn);
    REQUIRE(tracker.count() == 2);
    REQUIRE(first_conn->get_l4_proto() == IPPROTO_TCP);
}

TEST_CASE("IPv6 TTL modifier updates hop limit", "[ipv6][modifier]")
{
    const auto bytes = make_ipv6_tcp_packet();
    const auto view = parse_packet_view(bytes, ETH_P_IPV6);
    std::vector<Packet> packets{create_packet(view)};

    fooling::ip_ttl(packets, 9);

    REQUIRE(static_cast<const ip6_hdr*>(packets.front().network_hdr())->ip6_hlim == 9);
}
