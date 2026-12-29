//
// Created by klewy on 12/14/26.
//

#ifndef WAIWAIDPI_HELPER_HPP
#define WAIWAIDPI_HELPER_HPP

#include "packet_view.hpp"
#include <cstddef>

std::size_t tcp_payload_mss(const Packet &packet, const std::size_t mss);
std::optional<int> parse_mss_opt(std::span<const std::uint8_t> tcpb);


#endif// WAIWAIDPI_HELPER_HPP
