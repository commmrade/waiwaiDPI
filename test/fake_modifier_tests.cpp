#include "modify/common/fake.hpp"
#include "net/checksum.hpp"

#include <catch2/catch_all.hpp>
#include <toml++/toml.hpp>

namespace {
Packet make_tcp_packet(std::span<const std::uint8_t> payload)
{
    std::vector<std::uint8_t> bytes(sizeof(iphdr) + sizeof(tcphdr) + payload.size(), 0);
    auto *ip = reinterpret_cast<iphdr *>(bytes.data());
    ip->version = 4;
    ip->ihl = 5;
    ip->ttl = 64;
    ip->protocol = IPPROTO_TCP;
    ip->tot_len = htons(static_cast<std::uint16_t>(bytes.size()));
    ip->saddr = htonl(0x7f000001);
    ip->daddr = htonl(0x7f000002);

    auto *tcp = reinterpret_cast<tcphdr *>(bytes.data() + sizeof(iphdr));
    tcp->source = htons(12345);
    tcp->dest = htons(443);
    tcp->seq = htonl(1000);
    tcp->doff = 5;
    tcp->ack = 1;

    std::ranges::copy(payload, bytes.begin() + sizeof(iphdr) + sizeof(tcphdr));
    auto view = parse_packet_view(bytes, ETH_P_IP);
    return create_packet(view);
}

std::string bytes_as_string(const Packet &packet)
{
    const auto payload = packet.payload();
    return { reinterpret_cast<const char *>(payload.data()), payload.size() };
}
}

TEST_CASE("Fake modifier inserts configured blob before original packet", "[fake_modifier]")
{
    toml::table config{ { "fake_blob", "0xdeadbeef" } };
    Fake fake;
    fake.parse_config(&config);

    constexpr std::string_view original = "original";
    std::vector<Packet> packets{ make_tcp_packet(std::span{
        reinterpret_cast<const std::uint8_t *>(original.data()), original.size() }) };
    Connection conn;
    conn.set_l4_proto(IPPROTO_TCP);
    ModifyContext ctx{ .full_payload = {}, .markers = {}, .conn = conn };

    fake.modify(packets, ctx);

    REQUIRE(packets.size() == 2);
    REQUIRE(packets.front().is_fake_blob);
    REQUIRE(bytes_as_string(packets.front()) == std::string("\xde\xad\xbe\xef", 4));
    REQUIRE(packets.front().action.action == PacketAction::Action::SEND);
    REQUIRE_FALSE(packets.back().is_fake_blob);
    REQUIRE(bytes_as_string(packets.back()) == original);
}

TEST_CASE("Fake modifier honors repeats and fake packet TTL", "[fake_modifier]")
{
    toml::table config{ { "fake_blob", "0x0102" }, { "repeats", 3 }, { "ip_ttl", 11 } };
    Fake fake;
    fake.parse_config(&config);

    std::vector<Packet> packets{ make_tcp_packet({}) };
    Connection conn;
    conn.set_l4_proto(IPPROTO_TCP);
    ModifyContext ctx{ .full_payload = {}, .markers = {}, .conn = conn };

    fake.modify(packets, ctx);

    REQUIRE(packets.size() == 4);
    for (std::size_t i = 0; i < 3; ++i) {
        REQUIRE(packets[i].is_fake_blob);
        REQUIRE(bytes_as_string(packets[i]) == std::string("\x01\x02", 2));
        REQUIRE(static_cast<const iphdr *>(packets[i].network_hdr())->ttl == 11);
    }
    REQUIRE_FALSE(packets.back().is_fake_blob);
}

TEST_CASE("Fake modifier rejects invalid config", "[fake_modifier]")
{
    Fake missing_blob;
    toml::table empty_config;
    bool missing_blob_threw = false;
    try {
        missing_blob.parse_config(&empty_config);
    } catch (const std::runtime_error &) {
        missing_blob_threw = true;
    }
    REQUIRE(missing_blob_threw);

    Fake wrong_blob_type;
    toml::table wrong_blob_config{ { "fake_blob", 12 } };
    bool wrong_blob_threw = false;
    try {
        wrong_blob_type.parse_config(&wrong_blob_config);
    } catch (const std::runtime_error &) {
        wrong_blob_threw = true;
    }
    REQUIRE(wrong_blob_threw);
}
