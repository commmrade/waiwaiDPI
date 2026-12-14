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
    std::span<const std::uint8_t> packet;
    std::span<const std::uint8_t> payload;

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
    std::vector<std::uint8_t> packet;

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

    std::span<std::uint8_t> payload()
    {
        std::span<std::uint8_t> const packet_span{packet};
        return packet_span.subspan(static_cast<std::size_t>(payload_offset));
    }
    [[nodiscard]] std::span<const std::uint8_t> payload() const
    {
        std::span<const std::uint8_t> const packet_span{packet};
        return packet_span.subspan(static_cast<std::size_t>(payload_offset));
    }
};

[[nodiscard]] PacketView parse_packet_view(std::span<const std::uint8_t> packet, const std::uint16_t network_proto);
[[nodiscard]] PacketView parse_packet_view(const Packet &packet);
[[nodiscard]] Packet create_packet(const PacketView& view);
[[nodiscard]] Packet create_packet_from(const PacketView& pkt, std::span<const std::uint8_t> new_payload);

#endif// WAIWAIDPI_PACKET_HPP
