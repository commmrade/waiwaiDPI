//
// Created by klewy on 12/20/26.
//

#include "hostfakesplit.hpp"

void HostFakeSplit::modify(std::vector<Packet> &packets, ModifyContext &ctx) {}

bool HostFakeSplit::matches(const std::vector<Packet> &packets, const Connection &conn) const {}

void HostFakeSplit::parse_config(const toml::table *table) { IModifier::parse_config(table); }