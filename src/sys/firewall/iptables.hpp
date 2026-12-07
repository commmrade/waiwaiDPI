//
// Created by klewy on 9/21/26.
//

#ifndef WAIWAIDPI_IPTABLES_HPP
#define WAIWAIDPI_IPTABLES_HPP
#include <cstdint>
#include <memory>
#include <stdio.h>
#include <string_view>

class IpTables
{
    std::string family_;

public:
    explicit IpTables(const std::string_view family);
    ~IpTables();
    void flush();

    void add_filter(const std::uint8_t ts_proto, const std::uint16_t dport, const std::size_t packets_n, const std::uint32_t queue_num);
    void add_mark(const int mark);
};

namespace detail {
    void close_pipe(FILE* pipe);

    bool rule_exists_v4(const std::string_view rule);
    bool rule_exists_v6(const std::string_view rule);

    void rule_exec(const std::string_view rule);

    bool rule_exists(const std::string_view rule, const std::string_view family);
    void rule_add(const std::string_view rule, const std::string_view family);
    void rule_remove(const std::string_view rule, const std::string_view family);
}

#endif// WAIWAIDPI_IPTABLES_HPP
