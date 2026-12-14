//
// Created by klewy on 8/25/26.
//

#include "checksum.hpp"
#include <cstring>
#include <stdexcept>

void calc_packet_checksum(Packet &pkt)
{
    if (pkt.transport.proto == IPPROTO_TCP) {
        auto *tcp = static_cast<tcphdr *>(pkt.transport_hdr());
        tcp->check = 0;
        tcp->check = calc_transport_checksum(parse_packet_view(pkt));
    } else {
        auto* udp = static_cast<udphdr*>(pkt.transport_hdr());
        udp->check = 0;
        udp->check = calc_transport_checksum(parse_packet_view(pkt));
    }
}

std::uint16_t calc_transport_checksum(const PacketView& pkt)
{
    std::uint32_t sum = 0;

    // Sums big-endian 16-bit words. No ntohs/memcpy needed, and no alignment issues.
    const auto add_bytes = [&sum](const void* p, std::size_t len) {
        const auto* d = static_cast<const unsigned char*>(p);
        std::size_t i = 0;
        for (; i + 1 < len; i += 2) {
            sum += (static_cast<std::uint32_t>(d[i]) << 8) | d[i + 1];
        }
        if (i < len) {
            sum += static_cast<std::uint32_t>(d[i]) << 8;
        }
    };

    const std::size_t hdr_len = pkt.transport_hdr_len();
    const std::size_t l4_len  = hdr_len + pkt.payload.size();

    // Pseudo-header: only the addresses differ between v4 and v6
    std::visit([&](const auto* hdr) {
        using T = std::remove_cvref_t<decltype(*hdr)>;
        if constexpr (std::is_same_v<T, iphdr>) {
            add_bytes(&hdr->saddr, sizeof(hdr->saddr));   // 4 bytes
            add_bytes(&hdr->daddr, sizeof(hdr->daddr));
        } else {
            add_bytes(&hdr->ip6_src, sizeof(hdr->ip6_src)); // 16 bytes
            add_bytes(&hdr->ip6_dst, sizeof(hdr->ip6_dst));
        }
    }, pkt.network.hdr);

    // Length and protocol. v4 uses a 16-bit length, v6 a 32-bit one (high half is 0 for v4).
    // The zero padding bytes contribute nothing, so adding numeric values is enough.
    sum += static_cast<std::uint32_t>(l4_len >> 16);
    sum += static_cast<std::uint32_t>(l4_len & 0xFFFF);
    sum += pkt.transport.proto;

    // Transport header, skipping the checksum field itself (treated as zero)
    const auto* th = std::next(pkt.packet.data(), pkt.transport.offset);
    const std::size_t csum_off = (pkt.transport.proto == IPPROTO_TCP) ? 16 : 6; // UDP: 6
    add_bytes(th, csum_off);
    add_bytes(std::next(th, static_cast<std::ptrdiff_t>(csum_off + 2)), hdr_len - csum_off - 2);

    // Payload (the only part that can be odd-length, so it must be summed last)
    add_bytes(pkt.payload.data(), pkt.payload.size());

    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    auto csum = static_cast<std::uint16_t>(~sum);

    // UDP: a computed 0 is transmitted as 0xFFFF (0 means "no checksum")
    if (pkt.transport.proto == IPPROTO_UDP && csum == 0) {
        csum = 0xFFFF;
    }

    return htons(csum); // network order, ready to write into the header
}