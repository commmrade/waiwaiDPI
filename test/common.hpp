//
// Created by klewy on 8/14/26.
//


#include "conntrack/conn_tracker.hpp"
#include "classify/classifier.hpp"
#include <arpa/inet.h>
#include <catch2/catch_all.hpp>
#include <cstdint>
#include <netinet/ip.h>
#include <netinet/tcp.h>


struct Context
{
    Classifier* classifier{nullptr};
    ConnTracker* tracker{nullptr};
};

// Test fixtures currently use raw IPv4 packets. Keep their call sites concise
// while routing them through the production parser's explicit protocol API.
inline PacketView parse_packet_view(std::span<const std::uint8_t> packet)
{
    return ::parse_packet_view(packet, ETH_P_IP);
}

inline const iphdr& ipv4_header(const PacketView& packet)
{
    return *std::get<const iphdr*>(packet.network.hdr);
}

inline FlowKey flow_key(const PacketView& packet)
{
    const auto& ip = ipv4_header(packet);
    return {
        .net_proto = packet.network.proto,
        .src = IpAddr::from_v4(ip.saddr),
        .dst = IpAddr::from_v4(ip.daddr),
        .sport = packet.get_source_port(),
        .dport = packet.get_dest_port(),
        .ts_proto = packet.transport.proto,
    };
}


inline std::vector<std::uint8_t> construct_packet_from(std::span<const std::uint8_t> payload, const iphdr* old_ip, const tcphdr* old_tcp) {
    std::vector<std::uint8_t> packet;
    packet.resize(payload.size() + old_ip->ihl * 4 + old_tcp->doff * 4);

    std::uint8_t* ptr = packet.data();
    iphdr* ip = reinterpret_cast<iphdr*>(ptr);

    const std::size_t ip_hdr_size = old_ip->ihl * 4;
    std::memcpy(ip, old_ip, ip_hdr_size);
    ptr += ip_hdr_size;

    tcphdr* tcp = reinterpret_cast<tcphdr*>(ptr);
    const std::size_t tcp_hdr_size = old_tcp->doff * 4;
    std::memcpy(tcp, old_tcp, tcp_hdr_size);
    ptr += tcp_hdr_size;

    std::memcpy(ptr, payload.data(), payload.size());

    ip->tot_len = htons(old_ip->ihl * 4 + old_tcp->doff * 4 + payload.size());

    return packet;
}


