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

    virtual void add_filter(const std::uint8_t ts_proto, const std::uint16_t dport, const std::size_t packets_n, const std::uint32_t queue_num) = 0;
    virtual void add_mark(const int mark) = 0;

    static std::unique_ptr<FirewallIface> make_firewall(const std::string_view firewall, const std::string_view family);
};

/*
auto fw = make_firewall(fwtype: string); -- factory
fw.add_filter(family: string_view, ts_proto: uint8_t, dport: uint16_t, up_to_packets: size_t, queue_num: uint16_t);
fw.add_mark(family: string_view, mark: int);
fw.remove_filter(...);
fw.remove_mark(...);
*/

// class FirewallInterface
// {
// public:
//     virtual int add_filter(const std::string_view family, const std::uint8_t ts_proto, const std::uint16_t dport, const std::size_t packets_n, const std::uint32_t queue_num);
// };

// class Firewall
// {
//     publ
// };

#endif// WAIWAIDPI_FIREWALL_HPP
