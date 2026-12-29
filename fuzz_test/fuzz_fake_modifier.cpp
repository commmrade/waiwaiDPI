#include "modify/common/fake.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>
#include <toml++/toml.hpp>

namespace {
Packet make_packet()
{
    std::array<std::uint8_t, sizeof(iphdr) + sizeof(tcphdr)> bytes{};
    auto *ip = reinterpret_cast<iphdr *>(bytes.data());
    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->tot_len = htons(static_cast<std::uint16_t>(bytes.size()));
    auto *tcp = reinterpret_cast<tcphdr *>(bytes.data() + sizeof(iphdr));
    tcp->source = htons(23456);
    tcp->dest = htons(443);
    tcp->seq = htonl(1000);
    tcp->doff = 5;
    tcp->ack = 1;
    return create_packet(parse_packet_view(bytes, ETH_P_IP));
}

std::string encode_hex(std::span<const std::uint8_t> bytes)
{
    constexpr char digits[] = "0123456789abcdef";
    std::string result = "0x";
    result.reserve(2 + bytes.size() * 2);
    for (const auto byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}
}// namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    try {
        toml::table config{ { "fake_blob", encode_hex({ data, size }) } };
        Fake fake;
        fake.parse_config(&config);

        std::vector<Packet> packets{ make_packet() };
        Connection conn;
        ModifyContext ctx{ .full_payload = {}, .markers = {}, .conn = conn };
        fake.modify(packets, ctx);
    } catch (const std::exception &) {
        // Malformed configuration is an expected rejection.
    }

    return 0;
}
