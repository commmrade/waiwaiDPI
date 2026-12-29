//
// Created by klewy on 12/1/26.
//

#include "firewall.hpp"
#ifdef WAIWAIDPI_ENABLE_IPTABLES
#include "sys/firewall/iptables.hpp"
#endif
#ifdef WAIWAIDPI_ENABLE_NFTABLES
#include "sys/firewall/nftables.hpp"
#endif


std::unique_ptr<FirewallIface> FirewallIface::make_firewall(const std::string_view firewall,
    const std::string_view family)
{
    if (firewall == "iptables") {
#ifdef WAIWAIDPI_ENABLE_IPTABLES
        return std::make_unique<IpTables>(family);
#else
        throw std::runtime_error(
            "IpTables is selected, but it was not configured to do so at compile-time (-DwaiwaiDPI_ENABLE_IPTABLES)");
#endif
    } else if (firewall == "nftables") {
#ifdef WAIWAIDPI_ENABLE_NFTABLES
        return std::make_unique<NfTables>(family);
#else
        throw std::runtime_error(
            "NfTables is selected, but it was not configured to do so at compile-time (-DwaiwaiDPI_ENABLE_NFTABLES)");
#endif
    } else {
        throw std::runtime_error("Unknown firewall type");
    }
}