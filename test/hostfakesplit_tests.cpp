//
// Created by klewy on 12/21/26.
//

#include "classify/tcp/http_classifier.hpp"
#include "classify/tcp/tls_classifier.hpp"
#include "common.hpp"
#include "modify/tcp/hostfakesplit.hpp"

#include <catch2/catch_all.hpp>
#include <toml++/toml.hpp>

namespace {
class HostFakeSplitTestFixture
{
protected:
    ConnTracker tracker;
    Classifier classifier;
    Modifier modifier;
    std::vector<Packet> packets;

    void build_modifier(std::string_view config, L7Proto proto)
    {
        if (proto == L7Proto::HTTP) {
            classifier.add(std::make_unique<HttpClassifier>());
        } else {
            classifier.add(std::make_unique<TlsHandshakeClassifier>());
        }

        auto table = toml::parse(config);
        auto hostfakesplit = std::make_unique<HostFakeSplit>();
        hostfakesplit->parse_config(&table);
        modifier.add(std::move(hostfakesplit));
    }

    static std::vector<std::uint8_t> make_tcp_packet(std::span<const std::uint8_t> payload)
    {
        // IPv4 and TCP headers without options.
        std::vector<std::uint8_t> bytes{
            0x45, 0x00, 0x00, 0x00, 0x00, 0x01, 0x40, 0x00, 0x40, 0x06, 0x00, 0x00,
            127, 0, 0, 1, 127, 0, 0, 2,
            0x30, 0x39, 0x01, 0xbb, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x50, 0x18, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00
        };
        const auto size = bytes.size() + payload.size();
        bytes[2] = static_cast<std::uint8_t>(size >> 8);
        bytes[3] = static_cast<std::uint8_t>(size);
        bytes.insert(bytes.end(), payload.begin(), payload.end());
        return bytes;
    }

    void run(std::span<const std::uint8_t> payload)
    {
        const auto bytes = make_tcp_packet(payload);
        auto view = parse_packet_view(bytes, ETH_P_IP);
        view.packet_id = 123;
        auto conn = tracker.get_conn(flow_key(view));
        conn->track(view);
        conn->reasm_insert(view);
        const auto result = classifier.classify(conn->reasm_get());
        REQUIRE(result.first == ClassifyResult::DONE);
        REQUIRE(result.second.has_value());
        conn->set_payload_proto(*result.second);
        packets = conn->reasm_get();
        modifier.modify(packets, *conn);
    }

    static std::string payload_string(const Packet &packet)
    {
        const auto payload = packet.payload();
        return { reinterpret_cast<const char *>(payload.data()), payload.size() };
    }

    static std::vector<std::uint8_t> tls_hello(std::string_view host)
    {
        // ClientHello with a single server_name extension.
        std::vector<std::uint8_t> body{ 0x03, 0x03 };
        body.insert(body.end(), 32, 0);
        body.insert(body.end(), { 0, 0, 2, 0x13, 0x01, 1, 0 });
        const auto n = static_cast<std::uint8_t>(host.size());
        body.insert(body.end(), { 0, static_cast<std::uint8_t>(9 + n), 0, 0,
            0, static_cast<std::uint8_t>(5 + n), 0, static_cast<std::uint8_t>(3 + n), 0, 0, n });
        body.insert(body.end(), host.begin(), host.end());
        std::vector<std::uint8_t> hello{ 0x16, 0x03, 0x01, 0,
            static_cast<std::uint8_t>(body.size() + 4), 0x01, 0, 0, static_cast<std::uint8_t>(body.size()) };
        hello.insert(hello.end(), body.begin(), body.end());
        return hello;
    }
};

constexpr std::string_view http_request = "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n";
}

TEST_CASE_METHOD(HostFakeSplitTestFixture, "HostFakeSplit splits HTTP and surrounds the host with fake packets", "[hostfakesplit_modifier]")
{
    build_modifier(R"toml(tl_charset = "x"
        tl_suffix = ".net")toml", L7Proto::HTTP);
    run({ reinterpret_cast<const std::uint8_t *>(http_request.data()), http_request.size() });

    REQUIRE(packets.size() == 5);
    REQUIRE_FALSE(packets[0].is_fake_blob);
    REQUIRE(packets[1].is_fake_blob);
    REQUIRE_FALSE(packets[2].is_fake_blob);
    REQUIRE(packets[3].is_fake_blob);
    REQUIRE_FALSE(packets[4].is_fake_blob);
    REQUIRE(payload_string(packets[0]) == "GET / HTTP/1.1\r\nHost: ");
    REQUIRE(payload_string(packets[1]) == "xxxxxxx.net");
    REQUIRE(payload_string(packets[2]) == "example.com");
    REQUIRE(payload_string(packets[3]) == "xxxxxxx.net");
    REQUIRE(payload_string(packets[4]) == "\r\nConnection: close\r\n\r\n");
    REQUIRE(packets[0].action.action == PacketAction::Action::DROP_AND_SEND);
    for (std::size_t i = 1; i < packets.size(); ++i) {
        REQUIRE(packets[i].action.action == PacketAction::Action::SEND);
    }
}

TEST_CASE_METHOD(HostFakeSplitTestFixture, "HostFakeSplit repeats fake packets and applies TCP and IP options", "[hostfakesplit_modifier]")
{
    build_modifier(R"toml(repeats = 2
        tl_charset = "z"
        seq_off = -10
        ip_ttl = 7)toml", L7Proto::HTTP);
    run({ reinterpret_cast<const std::uint8_t *>(http_request.data()), http_request.size() });

    REQUIRE(packets.size() == 7);
    for (const auto i : { 1uz, 2uz, 4uz, 5uz }) {
        const auto &packet = packets[i];
        REQUIRE(packet.is_fake_blob);
        REQUIRE(payload_string(packet) == "zzzzzzz.zzz");
        REQUIRE(static_cast<const iphdr *>(packet.network_hdr())->ttl == 7);
        const auto *tcp = static_cast<const tcphdr *>(packet.transport_hdr());
        REQUIRE(ntohl(tcp->seq) == 0x1000 + http_request.find("example.com") - 10);
    }
    for (const auto i : { 0uz, 3uz, 6uz }) {
        REQUIRE_FALSE(packets[i].is_fake_blob);
        REQUIRE(static_cast<const iphdr *>(packets[i].network_hdr())->ttl == 64);
    }
}

TEST_CASE_METHOD(HostFakeSplitTestFixture, "HostFakeSplit splits TLS at the server name", "[hostfakesplit_modifier]")
{
    build_modifier(R"toml(tl_charset = "x")toml", L7Proto::TLS);
    const auto hello = tls_hello("example.com");
    run(hello);

    // The server name ends the record, so there is no trailing real segment.
    REQUIRE(packets.size() == 4);
    REQUIRE(packets[1].is_fake_blob);
    REQUIRE(packets[3].is_fake_blob);
    REQUIRE(payload_string(packets[1]) == "xxxxxxx.xxx");
    REQUIRE(payload_string(packets[2]) == "example.com");
    REQUIRE(payload_string(packets[3]) == "xxxxxxx.xxx");
    std::string original;
    for (const auto &packet : packets) {
        if (!packet.is_fake_blob) { original += payload_string(packet); }
    }
    REQUIRE(original == std::string(hello.begin(), hello.end()));
}

TEST_CASE_METHOD(HostFakeSplitTestFixture, "HostFakeSplit respects the configured payload protocol", "[hostfakesplit_modifier]")
{
    build_modifier(R"toml(l7_payload = "tls")toml", L7Proto::HTTP);
    run({ reinterpret_cast<const std::uint8_t *>(http_request.data()), http_request.size() });
    REQUIRE(packets.size() == 1);
    REQUIRE_FALSE(packets.front().is_fake_blob);
    REQUIRE(payload_string(packets.front()) == http_request);
}

TEST_CASE_METHOD(HostFakeSplitTestFixture, "HostFakeSplit adds TCP MD5 only to fake packets", "[hostfakesplit_modifier]")
{
    build_modifier(R"toml(tcp_md5 = true
        tl_charset = "x")toml", L7Proto::HTTP);
    run({ reinterpret_cast<const std::uint8_t *>(http_request.data()), http_request.size() });

    REQUIRE(packets.size() == 5);
    for (const auto &packet : packets) {
        const auto *tcp = static_cast<const tcphdr *>(packet.transport_hdr());
        if (packet.is_fake_blob) {
            REQUIRE(tcp->doff == 10);
            const auto *options = reinterpret_cast<const std::uint8_t *>(tcp) + sizeof(tcphdr);
            REQUIRE(options[0] == 19);
            REQUIRE(options[1] == 18);
        } else {
            REQUIRE(tcp->doff == 5);
        }
    }
}

TEST_CASE("HostFakeSplit rejects invalid configuration types", "[hostfakesplit_modifier]")
{
    for (const std::string_view config : {
             "badcksum = 1", "seq_off = true", "ts_off = false", "tcp_md5 = 1",
             "ip_ttl = \"7\"", "l7_payload = 1", "repeats = false",
             "tl_charset = 1", "tl_suffix = false", "l7_payload = \"invalid\"" }) {
        CAPTURE(config);
        auto table = toml::parse(config);
        HostFakeSplit hostfakesplit;
        REQUIRE_THROWS_AS(hostfakesplit.parse_config(&table), std::runtime_error);
    }
}
