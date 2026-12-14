//
// Created by klewy on 12/14/26.
//

#include "helper.hpp"

std::size_t tcp_payload_mss(const Packet& packet, const std::size_t mss)
{
    const auto network_header_size =
        static_cast<std::size_t>(packet.transport.offset - packet.network.offset);

    const auto base_network_header_size =
        packet.network.proto == ETH_P_IP ? sizeof(iphdr) : sizeof(ip6_hdr);

    if (network_header_size < base_network_header_size) {
        throw std::runtime_error("Invalid network header length");
    }

    const auto* tcp = static_cast<const tcphdr*>(packet.transport_hdr());
    const auto tcp_header_size = static_cast<std::size_t>(tcp->doff) * 4;

    if (tcp_header_size < sizeof(tcphdr)) {
        throw std::runtime_error("Invalid TCP header length");
    }

    const auto extra_headers =
        (network_header_size - base_network_header_size)
        + (tcp_header_size - sizeof(tcphdr));

    if (extra_headers >= mss) {
        throw std::runtime_error("Headers leave no room for TCP payload");
    }

    return mss - extra_headers;
}
