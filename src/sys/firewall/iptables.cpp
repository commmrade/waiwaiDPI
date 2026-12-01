//
// Created by klewy on 9/21/26.
//

#include "sys/firewall/iptables.hpp"

#include "conntrack/conn_tracker.hpp"

#include <cstring>
#include <print>


namespace detail {
    static void exec(const std::string_view rule, const std::string_view family)
    {
        const auto rule_str = std::string{ rule };
        if (family == "inet") {
            detail::rule_exec("iptables " + rule_str);
            detail::rule_exec("ip6tables " + rule_str);
        } else if (family == "ipv4") {
            detail::rule_exec("iptables " + rule_str);
        } else {
            detail::rule_exec("ip6tables " + rule_str);
        }
    }

    bool rule_exists(const std::string_view rule, const std::string_view family)
    {
        if (family == "inet") {
            return detail::rule_exists_v4(rule) && detail::rule_exists_v6(rule);
        } else if (family == "ipv4") {
            return detail::rule_exists_v4(rule);
        } else {
            return detail::rule_exists_v6(rule);
        }
    }
    void rule_add(const std::string_view rule, const std::string_view family) { exec(rule, family); }
    void rule_remove(const std::string_view rule, const std::string_view family) { exec(rule, family); }
    void close_pipe(FILE *pipe) { pclose(pipe); }
    bool rule_exists_v4(const std::string_view rule)
    {
        std::unique_ptr<FILE, decltype(&close_pipe)> const pipe(popen("iptables -S", "r"), close_pipe);
        if (pipe == nullptr) { throw std::runtime_error("Command 'check_rule4' could not be executed"); }

        std::string response;
        response.resize(1024);

        auto const rd = fread(response.data(), 1, response.size(), pipe.get());
        if (rd < 0) { throw std::runtime_error(std::strerror(errno)); }
        response.resize(rd);

        return response.contains(rule);
    }

    bool rule_exists_v6(const std::string_view rule)
    {
        std::unique_ptr<FILE, decltype(&close_pipe)> const pipe(popen("ip6tables -S", "r"), close_pipe);
        if (pipe == nullptr) { throw std::runtime_error("Command 'check_rule6' could not be executed"); }

        std::string response;
        response.resize(1024);

        auto const rd = fread(response.data(), 1, response.size(), pipe.get());
        if (rd < 0) { throw std::runtime_error(std::strerror(errno)); }
        response.resize(rd);

        return response.contains(rule);
    }

    void rule_exec(const std::string_view rule)
    {
        int ret = system(rule.data());
        if (ret < 0) { throw std::runtime_error(std::strerror(errno)); }
    }
} // namespace iptables::detail


IpTables::IpTables(const std::string_view family) : family_(family)
{
    detail::exec("-N WAIWAIDPI", family);
    detail::exec("-I OUTPUT -j WAIWAIDPI", family);
}

IpTables::~IpTables() { flush(); }

void IpTables::flush()
{
    detail::exec("-D OUTPUT -j WAIWAIDPI", family_);
    detail::exec("-F WAIWAIDPI", family_);
    detail::exec("-X WAIWAIDPI", family_);
}

static std::string convert_ts_proto_to_str(const std::uint8_t ts_proto)
{
    if (ts_proto == IPPROTO_TCP) {
        return "tcp";
    } else if (ts_proto == IPPROTO_UDP) {
        return "udp";
    }

    throw std::exception{};
}

int IpTables::add_filter(const std::uint8_t ts_proto,
    const std::uint16_t dport,
    const std::size_t packets_n,
    const std::uint32_t queue_num)
{
    detail::rule_add(std::format("-A WAIWAIDPI -p {} -m {} --dport {} "
                                   "-m connbytes --connbytes 0:{} --connbytes-dir original --connbytes-mode packets "
                                   "-j NFQUEUE --queue-num {}",
                           convert_ts_proto_to_str(ts_proto),
                           convert_ts_proto_to_str(ts_proto),
                           dport,
                           packets_n,
                           queue_num),
        family_);
    return 0;
}
int IpTables::add_mark(const int mark)
{
    detail::rule_add(std::format("-A WAIWAIDPI -m mark --mark {} -j ACCEPT", mark), family_);
    return 0;
}