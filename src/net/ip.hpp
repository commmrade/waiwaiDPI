//
// Created by klewy on 12/1/26.
//

#ifndef WAIWAIDPI_IP_HPP
#define WAIWAIDPI_IP_HPP

#include <array>
#include <cstdint>
#include <cstring>

struct IpAddr
{
    std::array<std::uint8_t, 16> bytes{};

    static IpAddr from_v4(std::uint32_t addr)
    {
        IpAddr a{};
        a.bytes[10] = a.bytes[11] = 0xff;
        std::memcpy(&a.bytes[12], &addr, 4);
        return a;
    }
    static IpAddr from_v6(const std::uint8_t *p)
    {
        IpAddr a{};
        std::memcpy(a.bytes.data(), p, 16);
        return a;
    }
    bool operator==(const IpAddr &) const = default;
};

namespace std {
template<> struct std::hash<IpAddr>
{
    std::size_t operator()(const IpAddr &a) const noexcept
    {
        const auto w = std::bit_cast<std::array<std::uint64_t, 2>>(a.bytes);
        return static_cast<std::size_t>(mix(mix(w[0]) ^ w[1]));
    }

private:
    // splitmix64 finalizer
    static constexpr std::uint64_t mix(std::uint64_t x) noexcept
    {
        x += 0x9e3779b97f4a7c15ULL;
        x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
        x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
        return x ^ (x >> 31);
    }
};
}// namespace std

#endif// WAIWAIDPI_IP_HPP
