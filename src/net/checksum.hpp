//
// Created by klewy on 8/25/26.
//

#ifndef WAIWAIDPI_CHECKSUM_HPP
#define WAIWAIDPI_CHECKSUM_HPP
#include "packet_view.hpp"

void calc_packet_checksum(Packet& pkt);
std::uint16_t calc_transport_checksum(const PacketView& pkt);

#endif// WAIWAIDPI_CHECKSUM_HPP
