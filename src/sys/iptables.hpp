//
// Created by klewy on 9/21/26.
//

#ifndef WAIWAIDPI_IPTABLES_HPP
#define WAIWAIDPI_IPTABLES_HPP
#include <memory>
#include <stdio.h>
#include <string_view>

namespace iptables {


namespace detail {
    void close_pipe(FILE* pipe);

    bool rule_exists_v4(const std::string_view rule);
    bool rule_exists_v6(const std::string_view rule);

    void rule_exec(const std::string_view rule);
}

bool rule_exists(const std::string_view rule, const std::string_view family);
void rule_add(const std::string_view rule, const std::string_view family);
void rule_remove(const std::string_view rule, const std::string_view family);

} // namespace iptables

#endif// WAIWAIDPI_IPTABLES_HPP
