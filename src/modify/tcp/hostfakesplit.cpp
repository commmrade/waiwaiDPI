//
// Created by klewy on 12/20/26.
//

#define SPDLOG_ACTIVE_LEVEL SPDLOG_LEVEL_TRACE
#include "spdlog/spdlog.h"
#include "hostfakesplit.hpp"
#include "modify/split.hpp"
#include <ranges>

void HostFakeSplit::modify(std::vector<Packet> &packets, ModifyContext &ctx)
{
    // TODO: use arguments instead of hardcode

    const std::array<Position, 2> positions{
        Position { .arg = std::string{Markers::HOSTSTART_STR}, .operation = Position::Operation::None, .offset = 0 },
        Position { .arg = std::string{Markers::HOSTEND_STR}, .operation = Position::Operation::None, .offset = 0 },
    };

    for (const auto& pos : positions) {
        auto filtered_packets = std::ranges::views::filter(packets, [](const Packet &packet) {
            return !packet.is_fake_blob;
        });

        auto res = split::split(filtered_packets, pos, ctx.markers, ctx.conn.get().payload_proto());
        if (!res) {
            SPDLOG_WARN(
                    "Wasn't able to split packet at {}:{}, because: {}", pos.arg, pos.offset, res.error());
        }
    }

    auto filtered_packets = std::ranges::views::filter(packets, [](const Packet &packet) {
        return !packet.is_fake_blob;
    });

    auto [view_iter, _] = helpers::find_packet_by_offset(filtered_packets, ctx.markers.hoststart.value());
    auto iter = view_iter.base();

    // TODO: generate it properly
    const std::string_view fake_host{"ovsvozgooner.me"};

    auto host_fake_1 = *iter;
    std::memcpy(std::next(host_fake_1.packet.data(), host_fake_1.payload_offset), fake_host.data(), fake_host.size());

    auto host_fake_2 = *iter;
    std::memcpy(std::next(host_fake_2.packet.data(), host_fake_2.payload_offset), fake_host.data(), fake_host.size());

    iter = packets.insert(iter, std::move(host_fake_1));
    packets.insert(std::next(iter, 2), std::move(host_fake_2));

    // TODO: Apply fooling
}

bool HostFakeSplit::matches([[maybe_unused]] const std::vector<Packet> &packets, const Connection &conn) const
{
    if (args_.l7_payload.has_value()) { return conn.payload_proto() == args_.l7_payload.value(); }
    return true;
}

void HostFakeSplit::parse_config(const toml::table *table)
{
    const auto *cksum_node = table->get("badcksum");
    if (cksum_node != nullptr) {
        if (!cksum_node->is_boolean()) { throw std::runtime_error("badcksum must be a bool"); }

        srand(time(nullptr));
        args_.badcksum = cksum_node->as_boolean()->get();
    }

    const auto seq_node = table->get("seq_off");
    if (seq_node != nullptr) {
        if (!seq_node->is_number()) { throw std::runtime_error("seq_off must be a number"); }

        args_.seq_offset.emplace(seq_node->as_integer()->get());
    }

    const auto *ts_node = table->get("ts_off");
    if (ts_node != nullptr) {
        if (!ts_node->is_number()) { throw std::runtime_error("ts_off must be a number"); }

        args_.ts_offset.emplace(ts_node->as_integer()->get());
    }

    const auto *tcp_md5_node = table->get("tcp_md5");
    if (tcp_md5_node != nullptr) {
        if (!tcp_md5_node->is_boolean()) { throw std::runtime_error("tcp_md5 must be a boolean"); }

        args_.tcp_md5 = tcp_md5_node->as_boolean()->get();
    }

    const auto *ip_ttl_node = table->get("ip_ttl");
    if (ip_ttl_node != nullptr) {
        if (!ip_ttl_node->is_number()) { throw std::runtime_error("ip_ttl must be a number"); }

        args_.ip_ttl.emplace(ip_ttl_node->as_integer()->get());
    }

    const auto *l7_proto_node = table->get("l7_payload");
    if (l7_proto_node != nullptr) {
        if (!l7_proto_node->is_string()) { throw std::runtime_error("l7_payload must be a string"); }

        const auto proto_str = l7_proto_node->as_string()->get();
        args_.l7_payload.emplace(string_to_proto(proto_str));
    }

    const auto *repeats_node = table->get("repeats");
    if (repeats_node != nullptr) {
        if (!repeats_node->is_number()) { throw std::runtime_error("'repeats' must be a number"); }

        args_.repeats.emplace(repeats_node->as_integer()->get());
    }
}