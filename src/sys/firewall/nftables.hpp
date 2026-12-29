//
// Created by klewy on 12/1/26.
//

#ifndef WAIWAIDPI_NFTABLES_HPP
#define WAIWAIDPI_NFTABLES_HPP
#include "sys/firewall/firewall.hpp"
#include <string_view>
#include <vector>

class nftnl_rule;
class NfTables final : public FirewallIface
{
    std::vector<char> buf_;
    std::uint16_t family_;

    void init();
    void send_rule(nftnl_rule *rule);
    void send(const void *req, const std::size_t size);

public:
    explicit NfTables(const std::string_view family);
    ~NfTables() override;

    void add_mark(const int mark) override;
    void add_filter(const std::uint8_t ts_proto,
        const std::uint16_t dport,
        const std::size_t packets_n,
        const std::uint32_t queue_num) override;

    void flush() override;
};

#endif// WAIWAIDPI_NFTABLES_HPP
