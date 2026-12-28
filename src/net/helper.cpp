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

std::optional<int> parse_mss_opt(std::span<const std::uint8_t> tcpb)
{
    if (tcpb.size() <= sizeof(tcphdr)) {
        return std::nullopt;// no TCP options
    }

    constexpr static std::uint8_t MSS_OPT_KIND = 2;
    constexpr static std::uint8_t MSS_OPT_SIZE = 4;

    tcpb = tcpb.subspan(sizeof(tcphdr));
    while (!tcpb.empty()) {
        if (tcpb.size() < 2) {
            return std::nullopt;// not enough bytes to get KIND,LENGTH
        }

        const auto kind = static_cast<std::uint8_t>(tcpb[0]);
        if (kind == 1) {// no-op
            tcpb = tcpb.subspan(1);
            continue;
        }

        const auto size = static_cast<std::uint8_t>(tcpb[1]);
        if (kind != MSS_OPT_KIND) {
            if (tcpb.size() < size) { return std::nullopt; }

            if (size <= 0) { throw std::runtime_error("Bad MSS option size"); }

            tcpb = tcpb.subspan(size);// size includes kind,length + payload
            continue;
        }

        if (size < MSS_OPT_SIZE || size > MSS_OPT_SIZE) { return std::nullopt; }

        return ntohs(*std::start_lifetime_as<std::uint16_t>(std::next(tcpb.data(), 2)));
    }

    return std::nullopt;
}
