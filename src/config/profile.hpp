//
// Created by klewy on 9/21/26.
//

#ifndef WAIWAIDPI_PROFILE_HPP
#define WAIWAIDPI_PROFILE_HPP
#include "classify/classifier.hpp"
#include "modify/modifier.hpp"
#include "sys/firewall/iptables.hpp"
#include "sys/firewall/nftables.hpp"

#include <print>
#include <toml++/impl/table.hpp>
#include <unordered_set>

struct Profile
{
    Classifier classifier;
    Modifier modifier;
};

struct pair_hash
{
    template<typename T, typename U>
    std::size_t operator()(const std::pair<T, U>& pair) const
    {
        return std::hash<T>()(pair.first) ^ std::hash<U>()(pair.second);
    }
};

std::unique_ptr<PayloadClassifier> create_classifier(const std::string_view name, const int transport_proto, const toml::table* table);
std::unique_ptr<IModifier> create_modifier(const std::string_view name, const int transport_proto, const toml::table* table);
std::unordered_map<std::pair<std::uint16_t, int>, Profile, pair_hash> build_profiles(const std::string_view cfg_path, const ConnTracker& tracker, FirewallIface& fw, const std::uint32_t queue_number, const std::string_view family);

#endif// WAIWAIDPI_PROFILE_HPP
