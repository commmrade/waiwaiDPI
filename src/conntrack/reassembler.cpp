//
// Created by klewy on 11/6/26.
//

#include "reassembler.hpp"
#include "net/checksum.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <cassert>

namespace {

std::uint32_t seq_of(const Packet &packet)
{ return ntohl(static_cast<const tcphdr *>(packet.transport_hdr())->seq); }

// RFC 1982 serial number comparison, correct across wraparound
bool seq_before(const std::uint32_t lhs, const std::uint32_t rhs) { return static_cast<std::int32_t>(lhs - rhs) < 0; }

// Packet carrying only [offset, offset + size) of the original payload
Packet trim(const PacketView &pkt, const std::size_t offset, const std::size_t size)
{
    auto res = create_packet_from(pkt, pkt.payload.subspan(offset, size));

    auto *tcp = static_cast<tcphdr *>(res.transport_hdr());
    tcp->seq = htonl(pkt.get_seq().value() + static_cast<std::uint32_t>(offset));
    calc_packet_checksum(res);

    // The kernel's copy still has the untrimmed payload, so it can't be just ACCEPTed
    if (res.action.action == PacketAction::Action::ACCEPT) { res.action.action = PacketAction::Action::DROP_AND_SEND; }

    return res;
}

}// namespace

void Reassembler::reset() { segs_.clear(); }

std::vector<std::uint32_t> Reassembler::insert(const PacketView &pkt)
{
    // UDP (QUIC): CRYPTO frames carry their own offsets, so order doesn't matter here
    if (pkt.transport.proto != IPPROTO_TCP) {
        segs_.push_back(create_packet(pkt));
        return {};
    }
    assert(!pkt.payload.empty());

    std::vector<std::uint32_t> redundant;
    const auto mark_redundant = [&redundant](const std::uint32_t id) {
        if (id != 0) { redundant.push_back(id); }
    };

    const auto seq = pkt.get_seq().value();
    // Offsets are relative to the lowest SEQ, which makes plain comparisons safe
    const auto base = !segs_.empty() && seq_before(seq_of(segs_.front()), seq) ? seq_of(segs_.front()) : seq;

    const auto start_of = [base](const Packet &packet) -> std::size_t { return seq_of(packet) - base; };
    const auto end_of = [&start_of](const Packet &packet) { return start_of(packet) + packet.payload().size(); };

    const std::size_t original_begin = seq - base;
    std::size_t begin = original_begin;
    std::size_t end = begin + pkt.payload.size();

    // First stored segment which ends after our start
    auto iter = std::ranges::find_if(segs_, [&](const Packet &packet) { return end_of(packet) > begin; });

    // Cut off the head that we already have (possibly spread over several segments)
    while (iter != segs_.end() && start_of(*iter) <= begin) {
        begin = end_of(*iter);
        ++iter;
    }
    if (begin >= end) {// pure retransmission
        mark_redundant(pkt.packet_id);
        return redundant;
    }

    // Stored segments fully inside the new one are replaced by it
    while (iter != segs_.end() && end_of(*iter) <= end) {
        mark_redundant(iter->action.packet_id);
        iter = segs_.erase(iter);
    }

    // Cut off the tail that overlaps the next segment
    if (iter != segs_.end()) { end = std::min(end, start_of(*iter)); }

    const bool untouched = end - begin == pkt.payload.size();
    segs_.insert(iter, untouched ? create_packet(pkt) : trim(pkt, begin - original_begin, end - begin));

    return redundant;
}
