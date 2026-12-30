//
// Created by klewy on 11/6/26.
//

#ifndef WAIWAIDPI_REASSEMBLER_HPP
#define WAIWAIDPI_REASSEMBLER_HPP
#include "net/packet_view.hpp"

#include <cstdint>
#include <vector>


class Reassembler
{
    // TCP: sorted by SEQ and never overlapping (holes are allowed). UDP: arrival order.
    std::vector<Packet> segs_;

public:
    void reset();
    // Returns NFQUEUE packet ids which are now redundant and must get NF_DROP:
    // either the new packet, or stored ones that it fully covers.
    // TCP packets must carry payload.
    std::vector<std::uint32_t> insert(const PacketView &pkt);
    [[nodiscard]] const std::vector<Packet> &get() const { return segs_; }
};


#endif// WAIWAIDPI_REASSEMBLER_HPP
