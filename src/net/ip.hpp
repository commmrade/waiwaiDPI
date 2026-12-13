//
// Created by klewy on 12/1/26.
//

#ifndef WAIWAIDPI_IP_HPP
#define WAIWAIDPI_IP_HPP

#include <cstdint>
#include <array>
#include <cstring>

struct IpAddr
{
    std::array<std::uint8_t, 16> bytes{};

    static IpAddr from_v4(std::uint32_t addr) {
        IpAddr a{};
        a.bytes[10] = a.bytes[11] = 0xff;
        std::memcpy(&a.bytes[12], &addr, 4);
        return a;
    }
    static IpAddr from_v6(const std::uint8_t* p) {
        IpAddr a{};
        std::memcpy(a.bytes.data(), p, 16);
        return a;
    }
    bool operator==(const IpAddr&) const = default;
};

#endif// WAIWAIDPI_IP_HPP
