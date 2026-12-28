//
// Created by klewy on 8/15/26.
//

#include "packet_view.hpp"

#include <cassert>
#include <cstring>
#include <linux/if_ether.h>
#include <netinet/ip6.h>
#include <ostream>
#include <print>
#include <stdexcept>

std::uint16_t PacketView::get_source_port() const
{
    switch (transport.proto) {
    case IPPROTO_TCP: {
        const auto *tcph = std::get<const tcphdr *>(transport.hdr);
        return ntohs(tcph->source);
        break;
    }
    case IPPROTO_UDP: {
        const auto *udph = std::get<const udphdr *>(transport.hdr);
        return ntohs(udph->source);
        break;
    }
    default: {
        throw std::runtime_error("This transport layer protocol is not supported");
    }
    }
}
std::uint16_t PacketView::get_dest_port() const
{
    switch (transport.proto) {
    case IPPROTO_TCP: {
        const auto *tcph = std::get<const tcphdr *>(transport.hdr);
        return ntohs(tcph->dest);
        break;
    }
    case IPPROTO_UDP: {
        const auto *udph = std::get<const udphdr *>(transport.hdr);
        return ntohs(udph->dest);
        break;
    }
    default: {
        throw std::runtime_error("This transport layer protocol is not supported");
    }
    }
}
std::optional<std::uint32_t> PacketView::get_seq() const
{
    switch (transport.proto) {
    case IPPROTO_TCP: {
        const auto *tcph = std::get<const tcphdr *>(transport.hdr);
        return ntohl(tcph->seq);
        break;
    }
    default: {
        return std::nullopt;
    }
    }
}
std::size_t PacketView::transport_hdr_len() const
{
    switch (transport.proto) {
    case IPPROTO_TCP: {
        const auto *tcph = std::get<const tcphdr *>(transport.hdr);
        return tcph->doff * 4;
        break;
    }
    case IPPROTO_UDP: {
        return sizeof(udphdr);
    }
    default: {
        return 0;
    }
    }
}
Packet create_packet(const PacketView &view)
{
    Packet pkt;
    pkt.packet.insert(pkt.packet.end(), view.packet.begin(), view.packet.end());

    pkt.network.offset = 0;
    pkt.network.proto = view.network.proto;

    pkt.transport.proto = view.transport.proto;
    pkt.transport.offset = view.transport.offset;

    pkt.payload_offset = pkt.transport.offset;

    switch (pkt.transport.proto) {
    case IPPROTO_TCP: {
        const auto *tcp = reinterpret_cast<const tcphdr *>(std::next(pkt.packet.data(), pkt.transport.offset));
        pkt.payload_offset += tcp->doff * 4;
        break;
    }
    case IPPROTO_UDP: {
        const auto *udph =
            reinterpret_cast<const udphdr *>(std::next(pkt.packet.data(), pkt.transport.offset));// NOLINT
        pkt.payload_offset += sizeof(udphdr);
        break;
    }
    default: {
        throw std::runtime_error("This transport layer protocol is not supported. How?");
    }
    }

    pkt.action.packet_id = view.packet_id;
    if (pkt.action.packet_id) { pkt.action.action = PacketAction::Action::ACCEPT; }

    return pkt;
}

Packet create_packet_from(const PacketView &pkt, std::span<const std::uint8_t> new_payload)
{
    Packet res = create_packet(pkt);
    res.packet.resize(static_cast<std::size_t>(res.payload_offset) + new_payload.size());

    if (!new_payload.empty()) {
        std::memcpy(std::next(res.packet.data(), res.payload_offset), new_payload.data(), new_payload.size());
    }

    if (res.network.proto == ETH_P_IP) {
        static_cast<iphdr*>(res.network_hdr())->tot_len =
            htons(static_cast<std::uint16_t>(static_cast<std::size_t>(res.transport.offset) + pkt.transport_hdr_len() + new_payload.size()));
    } else if (res.network.proto == ETH_P_IPV6) {
        auto* ip_hdr = static_cast<ip6_hdr*>(res.network_hdr());
        ip_hdr->ip6_plen = htons(static_cast<std::uint16_t>(ntohs(ip_hdr->ip6_plen) - pkt.payload.size() + new_payload.size()));
    }
    return res;
}

static bool check_transport(const std::uint8_t proto)
{
    return proto == IPPROTO_TCP || proto == IPPROTO_UDP;
}

static std::pair<std::ptrdiff_t, std::uint8_t> parse_ipv6(std::span<const std::uint8_t> packet)
{
    if (packet.size() < sizeof(ip6_hdr)) {
        throw std::runtime_error{"Failed to parse IPv6"};
    }
    const auto* ip6 = reinterpret_cast<const ip6_hdr*>(packet.data());

    const auto initial = packet;
    packet = packet.subspan(sizeof(*ip6));

    std::uint8_t transport_proto = ip6->ip6_nxt;

    if (!check_transport(ip6->ip6_nxt)) {
        auto skip_opt = [&] -> std::uint8_t {
            if (packet.size() < sizeof(ip6_ext)) {
                throw std::runtime_error("ill formed ipv6 extension");
            }

            const auto* ext = reinterpret_cast<const ip6_ext*>(packet.data());
            const auto opt_size = (ext->ip6e_len + 1) * 8;
            if (packet.size() < static_cast<std::size_t>(opt_size)) {
                throw std::runtime_error("Ill formed header");
            }

            packet = packet.subspan(static_cast<std::size_t>(opt_size));

            return ext->ip6e_nxt;
        };

        while (!check_transport((transport_proto = skip_opt()))) {}
    }

    assert(check_transport(transport_proto));
    return {static_cast<std::size_t>(std::distance(initial.data(), packet.data())), transport_proto};
}

PacketView parse_packet_view(std::span<const std::uint8_t> packet, const std::uint16_t network_proto)
{
    if (packet.empty()) {
        throw std::runtime_error("Packet is empty");
    }

    PacketView pkt;
    pkt.packet = packet;

    pkt.network.proto = network_proto;

    auto packet_ptr = packet;
    if (network_proto == ETH_P_IP) {
        if (packet_ptr.size() < sizeof(iphdr)) {
            throw std::runtime_error("Packet is too small");
        }

        const auto *iph = reinterpret_cast<const iphdr *>(packet_ptr.data());// NOLINT
        pkt.network.hdr = iph;

        pkt.transport.proto = iph->protocol;
        pkt.transport.offset = iph->ihl * 4;
    } else if (network_proto == ETH_P_IPV6) {
        if (packet_ptr.size() < sizeof(ip6_hdr)) {
            throw std::runtime_error("Packet is too small");
        }

        const auto* iph = reinterpret_cast<const ip6_hdr*>(packet_ptr.data());
        pkt.network.hdr = iph;

        const auto [t_off, t_proto] = parse_ipv6(packet_ptr);
        pkt.transport.proto = t_proto;
        pkt.transport.offset = t_off;
    } else {
        throw std::runtime_error("Funny Network proto number");
    }

    if (packet_ptr.size() < static_cast<std::size_t>(pkt.transport.offset)) {
        throw std::runtime_error("Packet transport offset does not match packet length");
    }
    packet_ptr = packet_ptr.subspan(static_cast<std::size_t>(pkt.transport.offset));

    switch (pkt.transport.proto) {
    case IPPROTO_TCP: {
        if (packet_ptr.size() < sizeof(tcphdr)) {
            throw std::runtime_error("Packet is too small to parse transport header");
        }

        const auto *tcph = reinterpret_cast<const tcphdr *>(packet_ptr.data());// NOLINT
        pkt.transport.hdr = tcph;
        break;
    }
    case IPPROTO_UDP: {
        if (packet_ptr.size() < sizeof(udphdr)) {
            throw std::runtime_error("Packet is too small to parse transport header");
        }

        const auto *udph = reinterpret_cast<const udphdr *>(packet_ptr.data());// NOLINT
        pkt.transport.hdr = udph;
        break;
    }
    default: {
        throw std::runtime_error("This transport layer protocol is not supported. How?");
    }
    }

    if (packet_ptr.size() < pkt.transport_hdr_len()) {
        throw std::runtime_error("Packet length does not match transport header length");
    }
    packet_ptr = packet_ptr.subspan(pkt.transport_hdr_len());

    pkt.payload = packet_ptr;

    return pkt;
}

PacketView parse_packet_view(const Packet &packet)
{
    PacketView pkt;
    pkt.packet = packet.packet;
    pkt.packet_id = packet.action.packet_id;

    pkt.network.proto = packet.network.proto;
    if (pkt.network.proto == ETH_P_IP) {
        pkt.network.hdr = static_cast<const iphdr*>(packet.network_hdr());
    } else if (pkt.network.proto == ETH_P_IPV6) {
        pkt.network.hdr = static_cast<const ip6_hdr*>(packet.network_hdr());
    } else {
        throw std::runtime_error("This network protocol is not supported");
    }

    pkt.transport.proto = packet.transport.proto;
    pkt.transport.offset = packet.transport.offset;
    if (pkt.transport.proto == IPPROTO_TCP) {
        pkt.transport.hdr = static_cast<const tcphdr*>(packet.transport_hdr());
    } else if (pkt.transport.proto == IPPROTO_UDP) {
        pkt.transport.hdr = static_cast<const udphdr*>(packet.transport_hdr());
    } else {
        throw std::runtime_error("This transport protocol is not supported");
    }

    pkt.payload = packet.payload();

    return pkt;
}
