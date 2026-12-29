//
// Created by klewy on 12/1/26.
//

#ifndef WAIWAIDPI_FIREWALL_HPP
#define WAIWAIDPI_FIREWALL_HPP
#include <cstdint>
#include <memory>
#include <string_view>

static constexpr inline std::string_view DEFAULT_TABLE_NAME = "WAIWAIDPI";

class FirewallIface
{
public:
    virtual ~FirewallIface() = default;

    virtual void flush() = 0;

    virtual void add_filter(const std::uint8_t ts_proto,
        const std::uint16_t dport,
        const std::size_t packets_n,
        const std::uint32_t queue_num) = 0;
    virtual void add_mark(const int mark) = 0;

    static std::unique_ptr<FirewallIface> make_firewall(const std::string_view firewall, const std::string_view family);
};

#endif// WAIWAIDPI_FIREWALL_HPP
