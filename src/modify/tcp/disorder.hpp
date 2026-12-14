//
// Created by klewy on 10/12/26.
//

#ifndef WAIWAIDPI_DISORDER_HPP
#define WAIWAIDPI_DISORDER_HPP

#include "../args.hpp"
#include "../modifier.hpp"
#include <unordered_set>

class Disorder : public IModifier
{
    // arguments
    struct
    {
        std::vector<Position> splits;
        std::optional<std::unordered_set<std::string>> allowed_hosts;// if std::nullopt, then let everything through
        std::optional<std::unordered_set<std::uint32_t>> allowed_ips;// if nullopt, then let everything through
        std::optional<std::vector<std::uint8_t>> fake_blob;
        bool badcksum{ false };
        std::optional<int> seq_offset;
        std::optional<int> ts_offset;
        bool tcp_md5{false};
        std::optional<std::uint8_t> ip_ttl;
        std::optional<L7Proto> l7_payload;
        std::optional<Position> seqovl;
        std::optional<std::vector<std::uint8_t>> seqovl_pat;
        std::optional<int> repeats;
    } args_;

    void seqovl(std::vector<Packet> &packets, ModifyContext &ctx);

    void process_fake(std::vector<Packet> &packets, ModifyContext &ctx);
    void process_orig(std::vector<Packet> &packets, ModifyContext &ctx);

public:
    void modify(std::vector<Packet> &packets, ModifyContext &ctx) override;
    bool matches(const std::vector<Packet> &packets, const Connection &conn) const override;
    void parse_config(const toml::table *table) override;

    [[nodiscard]] static constexpr std::string_view name() { return std::string_view{ "disorder" }; }
    [[nodiscard]] static constexpr int transport_protocol() { return IPPROTO_TCP; }
};


#endif// WAIWAIDPI_DISORDER_HPP
