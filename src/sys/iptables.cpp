//
// Created by klewy on 9/21/26.
//

#include "sys/iptables.hpp"

#include <cstring>

namespace iptables {

static void exec(const std::string_view rule, const std::string_view family)
{
    const auto rule_str = std::string{rule};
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
void rule_add(const std::string_view rule, const std::string_view family)
{
    exec(rule, family);
}
void rule_remove(const std::string_view rule, const std::string_view family)
{
    exec(rule, family);
}

namespace detail {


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
}
} // namespace iptables