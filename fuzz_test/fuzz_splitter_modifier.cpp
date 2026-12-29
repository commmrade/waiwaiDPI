#include "modify/tcp/splitter.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <toml++/toml.hpp>
#include <vector>

int Connection::get_mss() const { return 1460; }

namespace {
Packet make_tcp_packet(const std::span<const std::uint8_t> payload)
{
    std::vector<std::uint8_t> bytes(sizeof(iphdr) + sizeof(tcphdr) + payload.size(), 0);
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

    std::ranges::copy(payload, bytes.begin() + sizeof(iphdr) + sizeof(tcphdr));
    return create_packet(parse_packet_view(bytes, ETH_P_IP));
}

void fuzz_splitter(const std::span<const std::uint8_t> input, const L7Proto proto)
{
    const std::vector<std::uint8_t> payload{ input.begin(), input.end() };
    toml::array split_at;
    const auto split_count = std::min<std::size_t>(input.size(), 8);
    for (std::size_t i = 0; i < split_count; ++i) {
        const auto offset = static_cast<std::size_t>(input[i]) % (payload.size() + 2);
        split_at.push_back(static_cast<std::int64_t>(offset));
    }

    toml::table config;
    config.insert("split_at", std::move(split_at));

    Splitter splitter;
    splitter.parse_config(&config);

    std::vector<Packet> packets{ make_tcp_packet(payload) };
    Connection conn;
    conn.set_payload_proto(proto);
    ModifyContext ctx{ .full_payload = payload, .markers = {}, .conn = conn };
    splitter.modify(packets, ctx);
}
}// namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    const std::span<const std::uint8_t> input{ data, size };
    fuzz_splitter(input, L7Proto::UNKNOWN);
    fuzz_splitter(input, L7Proto::HTTP);
    fuzz_splitter(input, L7Proto::TLS);
    return 0;
}
