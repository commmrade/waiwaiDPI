//
// Created by klewy on 10/12/26.
//

#define SPDLOG_ACTIVE_LEVEL SPDLOG_LEVEL_TRACE
#include "modify/tcp/disorder.hpp"
#include "../common.hpp"
#include "../split.hpp"
#include "modify/args.hpp"
#include "modify/fooling.hpp"
#include "modify/markers.hpp"
#include "net/checksum.hpp"
#include "spdlog/spdlog.h"
#include <arpa/inet.h>
#include <iostream>
#include <ranges>

static std::optional<std::size_t> calculate_seqovl_off(const Position &seqovl, const Markers &markers)
{
    const auto &pos = seqovl;
    std::size_t ret = 0;

    const auto &marks = markers;
    if (pos.arg == Markers::HOSTSTART_STR) {
        if (!marks.hoststart.has_value()) { return std::nullopt; }

        ret = helpers::do_operation(marks.hoststart.value(), pos.operation, pos.offset);
    } else if (pos.arg == Markers::HOSTEND_STR) {
        if (!marks.hostend.has_value()) { return std::nullopt; }

        ret = helpers::do_operation(marks.hostend.value(), pos.operation, pos.offset);
    } else if (pos.arg == Markers::HOSTMID_STR) {
        if (!marks.hostmid.has_value()) { return std::nullopt; }

        ret = helpers::do_operation(marks.hostmid.value(), pos.operation, pos.offset);
    } else if (pos.arg == Markers::SNIEXT_STR) {
        if (!marks.hostend.has_value()) { return std::nullopt; }

        ret = helpers::do_operation(marks.sniext.value(), pos.operation, pos.offset);
    } else {
        ret = pos.offset;
    }

    return ret;
}

void Disorder::seqovl(std::vector<Packet> &packets, ModifyContext& ctx)
{
    const auto seqovl_opt = calculate_seqovl_off(args_.seqovl.value(), ctx.markers);
    if (!seqovl_opt.has_value()) {
        SPDLOG_WARN("Could not figured out seqovl offset");
        return;
    }
    const auto seqovl_num = seqovl_opt.value();

    auto iter = std::ranges::find_if(packets, [](const Packet &packet) {
        return !packet.is_fake_blob;
    });
    if (iter == packets.end()) { return; }
    ++iter; // second orig segment

    if (static_cast<std::size_t>(seqovl_num) >= packets.front().payload().size()) {
        SPDLOG_WARN("Seqovl is too big");
        return;
    }

    auto &packet = *iter;
    const auto packet_view = parse_packet_view(packet);
    const auto packet_pl = packet.payload();

    std::vector<char> new_payload(packet.payload().size() + seqovl_num, 0);

    if (args_.seqovl_pat.has_value()) {
        std::span<char> whole{ new_payload.data(), seqovl_num };// NOLINT

        while (!whole.empty()) {
            const auto chunk_size = std::min(args_.seqovl_pat.value().size(), whole.size());
            auto chunk = whole.subspan(0, chunk_size);
            std::memcpy(chunk.data(), args_.seqovl_pat.value().data(), chunk_size);
            whole = whole.subspan(chunk_size);
        }
    }

    std::memcpy(
        std::next(new_payload.data(), static_cast<std::ptrdiff_t>(seqovl_num)), packet_pl.data(), packet_pl.size());

    auto *tcp = static_cast<tcphdr *>(packet.transport_hdr());
    auto *iph = packet.network_hdr();

    unsigned long mss = 0;
    if (packet.network.proto == ETH_P_IP) {
        const auto *ip = static_cast<const iphdr*>(packet.network_hdr());
        mss = static_cast<std::size_t>(ctx.conn.get().get_mss()) - (ip->ihl * 4 - sizeof(iphdr)) - (tcp->doff * 4 - sizeof(*tcp));
    } else { // IPv6
        const auto* ip = static_cast<const ip6_hdr*>(packet.network_hdr());
        mss = static_cast<std::size_t>(ctx.conn.get().get_mss()) - ip->ip6_plen - (packet.packet.size() - packet.payload_offset) - (packet.payload_offset - packet.transport.offset);
    }

    auto start_seq = ntohl(tcp->seq) - static_cast<std::uint32_t>(seqovl_num);
    if (new_payload.size() > mss) {
        auto splitted = segmentize(new_payload, mss, packet, start_seq);

        iter = packets.erase(iter);
        packets.insert(iter, std::make_move_iterator(splitted.begin()), std::make_move_iterator(splitted.end()));
    } else {
        auto new_packet = create_packet_from(packet_view, new_payload);
        new_packet.is_fake_blob = packet.is_fake_blob;
        if (packet.action.action == PacketAction::Action::SEND) {
            new_packet.action.action = PacketAction::Action::SEND;
        } else {
            new_packet.action.action = PacketAction::Action::DROP_AND_SEND;
            new_packet.action.packet_id = packet.action.packet_id;
        }

        auto *tcp = static_cast<tcphdr *>(new_packet.transport_hdr());// NOLINT
        tcp->seq = htonl(start_seq);
        calc_packet_checksum(new_packet);

        std::swap(packet, new_packet);
    }
}
void Disorder::process_fake(std::vector<Packet> &packets, ModifyContext &ctx)
{
    auto filtered_packets = std::ranges::views::filter(packets, [](const Packet &packet) {
        return packet.is_fake_blob;
    });

    if (args_.seq_offset.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::sequence_offset(filtered_packets, args_.seq_offset.value());
        } else {
            SPDLOG_ERROR("Seq. Offset is defined but the L4 protocol is not TCP");
        }
    }

    if (args_.ts_offset.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::timestamp_offset(filtered_packets, args_.ts_offset.value());
        } else {
            SPDLOG_WARN("TS Offset is defined but the protocol is not TCP");
        }
    }

    if (args_.ip_ttl.has_value()) {
        fooling::ip_ttl(filtered_packets, args_.ip_ttl.value());
    }

    if (args_.badcksum) {
        fooling::badchecksum(filtered_packets, ctx.conn.get().get_l4_proto());
    }

    if (args_.tcp_md5) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::tcp_md5(filtered_packets);
        } else {
            SPDLOG_ERROR("TCP MD5 is used only for TCP");
        }
    }
}
void Disorder::process_orig(std::vector<Packet> &packets, ModifyContext &ctx)
{
    auto filtered_packets = std::ranges::views::filter(packets, [](const Packet &packet) {
        return !packet.is_fake_blob;
    });

    if (!args_.splits.empty()) {
        SPDLOG_INFO("DOING SPLIT");
        for (const auto &split_pos : args_.splits) {
            auto split_view = std::ranges::views::filter(packets, [](const Packet &packet) {
                return !packet.is_fake_blob;
            });

            auto res = split::split(split_view, split_pos, ctx.markers, ctx.conn.get().payload_proto());
            if (!res) {
                SPDLOG_WARN(
                    "Wasn't able to split packet at {}:{}, because: {}", split_pos.arg, split_pos.offset, res.error());
            }
        }
    }

    if (args_.seq_offset.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::sequence_offset(filtered_packets, args_.seq_offset.value());
        } else {
            SPDLOG_ERROR("Seq. Offset is defined but the L4 protocol is not TCP");
        }
    }

    if (args_.ts_offset.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::timestamp_offset(filtered_packets, args_.ts_offset.value());
        } else {
            SPDLOG_WARN("TS Offset is defined but the protocol is not TCP");
        }
    }

    if (args_.ip_ttl.has_value()) {
        fooling::ip_ttl(filtered_packets, args_.ip_ttl.value());
    }

    if (args_.seqovl.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            seqovl(packets, ctx);
        } else {
            SPDLOG_WARN("Seqovl is defined but the protocol is not TCP");
        }
    }

    if (args_.badcksum) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            for (auto &packet : filtered_packets) {
                auto *tcp = static_cast<tcphdr *>(packet.transport_hdr());
                tcp->check = 0;
                tcp->check = htonl(rand() % 256);
            }
        } else {
            SPDLOG_ERROR("Bad Checksum for protocols other than TCP hasn't been implemented yet");
        }
    }

    if (args_.badcksum) {
        fooling::badchecksum(filtered_packets, ctx.conn.get().get_l4_proto());
    }

    if (args_.tcp_md5) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::tcp_md5(filtered_packets);
        } else {
            SPDLOG_ERROR("TCP MD5 is used only for TCP");
        }
    }
}

void Disorder::modify(std::vector<Packet> &packets, ModifyContext& ctx)
{
    if (args_.fake_blob.has_value()) {
        const auto front_view = parse_packet_view(packets.front());

        Packet new_packet = create_packet_from(front_view, args_.fake_blob.value());
        new_packet.action.action = PacketAction::Action::SEND;
        new_packet.action.packet_id = 0;

        std::vector<Packet> blob_packets;
        const auto fake_n = static_cast<std::size_t>(args_.repeats.value_or(1));
        blob_packets.reserve(fake_n);
        for (std::size_t i = 0; i < fake_n; ++i) {
            blob_packets.push_back(new_packet);
            blob_packets.back().is_fake_blob = true;
            calc_packet_checksum(blob_packets.back());
        }

        process_fake(blob_packets, ctx);

        packets.insert(
            packets.begin(), std::make_move_iterator(blob_packets.begin()), std::make_move_iterator(blob_packets.end()));
    } else {
        process_orig(packets, ctx);
    }

    auto reversible = std::ranges::views::filter(packets, [handle_fake = false](const Packet &packet) {
        return (handle_fake && packet.is_fake_blob) || (!handle_fake && !packet.is_fake_blob);
    });
    std::reverse(reversible.begin(), reversible.end());// NOLINT
}

bool Disorder::matches([[maybe_unused]] const std::vector<Packet> &packets, const Connection &conn) const
{
    if (args_.l7_payload.has_value()) { return conn.payload_proto() == args_.l7_payload.value(); }
    return true;
}

void Disorder::parse_config(const toml::table *table)
{
    const auto *split_node = table->get("split_at");
    if (split_node != nullptr) {
        if (!split_node->is_array()) {
            throw std::runtime_error(std::format("split_at must be an array for '{}'", Disorder::name()));
        }

        for (const auto &node : *split_node->as_array()) {
            Position new_split{};
            if (node.is_number()) {
                new_split.offset = static_cast<std::size_t>(node.as_integer()->get());
            } else {
                const auto split_str = node.as_string()->get();
                new_split = parse_position(split_str);
            }
            args_.splits.push_back(std::move(new_split));
        }
    }

    const auto *blob_node = table->get("fake_blob");
    if (blob_node != nullptr) {
        if (!blob_node->is_string()) { throw std::runtime_error("fake_blob must be a string"); }

        auto buf = parse_blob(blob_node->as_string()->get());
        args_.fake_blob.emplace(std::move(buf));
    }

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

    const auto *seqovl_node = table->get("seqovl");
    if (seqovl_node != nullptr) {
        Position new_pos{};
        if (seqovl_node->is_number()) {
            new_pos.offset = static_cast<std::size_t>(seqovl_node->as_integer()->get());
        } else {
            const auto split_str = seqovl_node->as_string()->get();
            new_pos = parse_position(split_str);
        }
        args_.seqovl.emplace(new_pos);
    }

    const auto *seqovl_ptrn_node = table->get("seqovl_pattern");
    if (seqovl_ptrn_node != nullptr) {
        if (!seqovl_ptrn_node->is_string()) { throw std::runtime_error("seqovl_pattern must be a string"); }

        auto buf = parse_blob(seqovl_ptrn_node->as_string()->get());
        args_.seqovl_pat.emplace(std::move(buf));
    }

    const auto* tcp_md5_node = table->get("tcp_md5");
    if (tcp_md5_node != nullptr) {
        if (!tcp_md5_node->is_boolean()) {
            throw std::runtime_error("tcp_md5 must be a boolean");
        }

        args_.tcp_md5 = tcp_md5_node->as_boolean()->get();
    }

    const auto* repeats_node = table->get("repeats");
    if (repeats_node != nullptr) {
        if (!repeats_node->is_number()) {
            throw std::runtime_error("'repeats' must be a number");
        }

        args_.repeats.emplace(repeats_node->as_integer()->get());
    }
}