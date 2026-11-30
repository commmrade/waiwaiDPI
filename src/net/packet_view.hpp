//
// Created by klewy on 8/15/26.
//

#ifndef WAIWAIDPI_PACKET_HPP
#define WAIWAIDPI_PACKET_HPP

#include <cstdint>
#include <linux/if_ether.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <optional>
#include <span>
#include <stdexcept>
#include <variant>
#include <vector>

struct PacketView
{
    std::span<const char> packet;
    std::span<const char> payload;

    struct
    {
        std::variant<const iphdr*, const ip6_hdr*> hdr;
        std::uint16_t proto;
    } network;
    struct
    {
        std::variant<const tcphdr *, const udphdr *> hdr;
        std::ptrdiff_t offset;
        std::uint8_t proto;
    } transport;

    std::uint32_t packet_id{};

    [[nodiscard]] std::uint16_t get_source_port() const;
    [[nodiscard]] std::uint16_t get_dest_port() const;
    [[nodiscard]] std::optional<std::uint32_t> get_seq() const;
    [[nodiscard]] std::size_t transport_hdr_len() const;
};

struct PacketAction
{
    std::uint32_t packet_id;
    enum class Action : std::uint8_t {
        ACCEPT,// NF_ACCEPT(packet_id)
        DROP,// NF_DROP(packet_id)
        DROP_AND_SEND,// NF_DROP(packet_id) + send(raw_sock, ...)
        SEND// send(raw_sock, ...)
    } action;
};

struct Packet
{
    std::vector<char> packet;

    struct
    {
        std::ptrdiff_t offset{0};
        std::uint16_t proto;
    } network;
    struct
    {
        std::ptrdiff_t offset;
        std::uint8_t proto;
    } transport;

    std::ptrdiff_t payload_offset{};

    PacketAction action{ .packet_id = 0, .action = PacketAction::Action::SEND };

    bool is_fake_blob{false};

    void* network_hdr()
    {
        return static_cast<void*>(std::next(packet.data(), network.offset));
    }
    [[nodiscard]] const void* network_hdr() const
    {
        return static_cast<const void*>(std::next(packet.data(), network.offset));
    }

    void* transport_hdr()
    {
        return static_cast<void*>(std::next(packet.data(), transport.offset));
    }

    [[nodiscard]] const void* transport_hdr() const
    {
        return static_cast<const void*>(std::next(packet.data(), transport.offset));
    }

    std::span<char> payload()
    {
        std::span<char> const packet_span{packet};
        return packet_span.subspan(static_cast<std::size_t>(payload_offset));
    }
    [[nodiscard]] std::span<const char> payload() const
    {
        std::span<const char> const packet_span{packet};
        return packet_span.subspan(static_cast<std::size_t>(payload_offset));
    }
};

[[nodiscard]] PacketView parse_packet_view(std::span<const char> packet, const std::uint16_t network_proto = 0x0800);
[[nodiscard]] PacketView parse_packet_view(const Packet &packet);
[[nodiscard]] Packet create_packet(const PacketView& view);
[[nodiscard]] Packet create_packet_from(const PacketView& pkt, std::span<const char> new_payload);

#endif// WAIWAIDPI_PACKET_HPP
