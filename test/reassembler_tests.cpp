#include "conntrack/reassembler.hpp"
#include <arpa/inet.h>
#include <catch2/catch_all.hpp>
#include <cstring>
#include <string>
#include <string_view>

namespace {

using Ids = std::vector<std::uint32_t>;

// Inserts a minimal IPv4/TCP packet with no options
Ids insert(Reassembler &reasm, const std::uint32_t id, const std::uint32_t seq, const std::string_view payload)
{
    std::vector<std::uint8_t> raw(sizeof(iphdr) + sizeof(tcphdr) + payload.size());

    iphdr iph{};
    iph.version = 4;
    iph.ihl = 5;
    iph.protocol = IPPROTO_TCP;
    iph.tot_len = htons(static_cast<std::uint16_t>(raw.size()));
    std::memcpy(raw.data(), &iph, sizeof(iph));

    tcphdr tcph{};
    tcph.seq = htonl(seq);
    tcph.doff = 5;
    tcph.ack = 1;
    std::memcpy(raw.data() + sizeof(iph), &tcph, sizeof(tcph));

    std::memcpy(raw.data() + sizeof(iph) + sizeof(tcph), payload.data(), payload.size());

    auto view = parse_packet_view(raw, ETH_P_IP);
    view.packet_id = id;
    return reasm.insert(view);
}

// Payloads glued in storage order
std::string stream(const Reassembler &reasm)
{
    std::string out;
    for (const auto &pkt : reasm.get()) {
        const auto payload = pkt.payload();
        out.append(reinterpret_cast<const char *>(payload.data()), payload.size());
    }
    return out;
}

}// namespace

TEST_CASE("Out of order segments are sorted", "[reassembler]")
{
    Reassembler reasm;
    CHECK(insert(reasm, 1, 1007, "hij").empty());
    CHECK(insert(reasm, 2, 1000, "abc").empty());
    CHECK(insert(reasm, 3, 1003, "defg").empty());

    CHECK(stream(reasm) == "abcdefghij");
}

TEST_CASE("Exact retransmission is reported as redundant", "[reassembler]")
{
    Reassembler reasm;
    insert(reasm, 1, 1000, "abc");

    CHECK(insert(reasm, 2, 1000, "abc") == Ids{ 2 });
    CHECK(reasm.get().size() == 1);
}

TEST_CASE("Longer retransmission keeps only the new tail", "[reassembler]")
{
    Reassembler reasm;
    insert(reasm, 1, 1000, "abc");

    CHECK(insert(reasm, 2, 1000, "abcdef").empty());
    REQUIRE(reasm.get().size() == 2);
    CHECK(stream(reasm) == "abcdef");
    CHECK(reasm.get()[1].action.action == PacketAction::Action::DROP_AND_SEND);
}

TEST_CASE("Segment covered by a bigger one is replaced", "[reassembler]")
{
    Reassembler reasm;
    insert(reasm, 1, 1003, "de");

    CHECK(insert(reasm, 2, 1000, "abcdefg") == Ids{ 1 });
    REQUIRE(reasm.get().size() == 1);
    CHECK(stream(reasm) == "abcdefg");
    CHECK(reasm.get()[0].action.action == PacketAction::Action::ACCEPT);
}

TEST_CASE("Tail overlapping the next segment is trimmed", "[reassembler]")
{
    Reassembler reasm;
    insert(reasm, 1, 1004, "efgh");

    CHECK(insert(reasm, 2, 1000, "abcdef").empty());
    REQUIRE(reasm.get().size() == 2);
    CHECK(stream(reasm) == "abcdefgh");
    CHECK(reasm.get()[0].action.action == PacketAction::Action::DROP_AND_SEND);
}

TEST_CASE("Order is correct across SEQ wraparound", "[reassembler]")
{
    Reassembler reasm;
    insert(reasm, 1, 0, "def");
    insert(reasm, 2, 0xFFFFFFFD, "abc");

    CHECK(stream(reasm) == "abcdef");
}
