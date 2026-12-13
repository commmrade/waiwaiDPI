//
// Created by klewy on 12/1/26.
//

#include "firewall.hpp"
#include "sys/firewall/iptables.hpp"
#include "sys/firewall/nftables.hpp"

std::unique_ptr<FirewallIface> FirewallIface::make_firewall(const std::string_view firewall,
    const std::string_view family)
{
    if (firewall == "iptables") {
        return std::make_unique<IpTables>(family);
    } else if (firewall == "nftables") {
        return std::make_unique<NfTables>(family);
    } else {
        throw std::runtime_error("Unknown firewall type");
    }
}