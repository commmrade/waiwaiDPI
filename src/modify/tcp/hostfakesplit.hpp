//
// Created by klewy on 12/20/26.
//

#ifndef WAIWAIDPI_HOSTFAKESPLIT_HPP
#define WAIWAIDPI_HOSTFAKESPLIT_HPP

#include "modify/args.hpp"
#include "modify/modifier.hpp"


class HostFakeSplit final : public IModifier
{
private:
    struct
    {
        bool badcksum{ false };
        std::optional<int> seq_offset;
        std::optional<int> ts_offset;
        bool tcp_md5{ false };
        std::optional<std::uint8_t> ip_ttl;
        std::optional<L7Proto> l7_payload;
        std::optional<int> repeats;

        std::optional<std::string> tl_charset;
        std::optional<std::string> tl_suffix;
    } args_;

    void process_fake(const ModifyContext &ctx, Packet &fake_packet, const std::string_view fake_host);

public:
    void modify(std::vector<Packet> &packets, ModifyContext &ctx) override;
    [[nodiscard]] bool matches(const std::vector<Packet> &packets,
        const Connection &conn) const override;// used to make sure that these packets can be processed by this modifier
    void parse_config([[maybe_unused]] const toml::table *table) override;

    [[nodiscard]] static constexpr std::string_view name() { return std::string_view{ "hostfakesplit" }; }
    [[nodiscard]] static constexpr int transport_protocol() { return IPPROTO_TCP; }
};


#endif// WAIWAIDPI_HOSTFAKESPLIT_HPP
