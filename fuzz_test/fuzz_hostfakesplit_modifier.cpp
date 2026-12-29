#include "modify/tcp/hostfakesplit.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <span>
#include <toml++/toml.hpp>
#include <vector>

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

void fuzz_hostfakesplit(const std::span<const std::uint8_t> input, const L7Proto proto)
{
    std::vector<std::uint8_t> payload{ input.begin(), input.end() };
    if (payload.empty()) { payload.push_back('a'); }

    toml::table config;
    if (!input.empty()) { config.insert("repeats", static_cast<std::int64_t>(1 + (input.front() % 2))); }

    HostFakeSplit modifier;
    modifier.parse_config(&config);

    std::vector<Packet> packets{ make_tcp_packet(payload) };
    Connection conn;
    conn.set_payload_proto(proto);

    Markers markers{};
    markers.hoststart = 0;
    markers.hostend = payload.size();
    markers.hostmid = payload.size() / 2;

    ModifyContext ctx{ .full_payload = payload, .markers = markers, .conn = conn };
    modifier.modify(packets, ctx);
}
}// namespace

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    const std::span<const std::uint8_t> input{ data, size };
    fuzz_hostfakesplit(input, L7Proto::UNKNOWN);
    fuzz_hostfakesplit(input, L7Proto::HTTP);
    fuzz_hostfakesplit(input, L7Proto::TLS);
    return 0;
}
