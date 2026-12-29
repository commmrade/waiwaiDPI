//
// Created by klewy on 9/21/26.
//

#ifndef WAIWAIDPI_IPTABLES_HPP
#define WAIWAIDPI_IPTABLES_HPP
#include "sys/firewall/firewall.hpp"
#include <cstdint>
#include <memory>
#include <stdio.h>
#include <string_view>

class IpTables final : public FirewallIface
{
    std::string family_;

    static void exec(const std::string_view rule, const std::string_view family);
    static bool rule_exists_v4(const std::string_view rule);
    static bool rule_exists_v6(const std::string_view rule);

    static void rule_exec(const std::string_view rule);

    static bool rule_exists(const std::string_view rule, const std::string_view family);
    static void rule_add(const std::string_view rule, const std::string_view family);
    static void rule_remove(const std::string_view rule, const std::string_view family);

public:
    explicit IpTables(const std::string_view family);
    ~IpTables() override;
    void flush() override;

    void add_filter(const std::uint8_t ts_proto,
        const std::uint16_t dport,
        const std::size_t packets_n,
        const std::uint32_t queue_num) override;
    void add_mark(const int mark) override;
};

namespace detail {
void close_pipe(FILE *pipe);
}

#endif// WAIWAIDPI_IPTABLES_HPP
