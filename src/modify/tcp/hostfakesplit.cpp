//
// Created by klewy on 12/20/26.
//

#define SPDLOG_ACTIVE_LEVEL SPDLOG_LEVEL_TRACE
#include "hostfakesplit.hpp"

#include "modify/fooling.hpp"
#include "modify/split.hpp"
#include "spdlog/spdlog.h"

#include <random>
#include <ranges>

struct FakeHostOptions
{
    // Characters used for the random part. Hyphens are only placed inside a label.
    std::string_view charset = "abcdefghijklmnopqrstuvwxyz";
    // Forced tail, e.g. ".com". Ignored if longer than the host.
    std::string_view suffix;
    // Keep '.' at their original positions (preserves the label layout).
    bool keep_dots = true;
    // Keep the last label (".com") unchanged. Ignored if `suffix` is applied.
    bool keep_tld = false;
    // Allow '-' inside labels (only if present in `charset`).
    bool allow_hyphens = true;
};

static std::string generate_hostname(const std::string_view host, const FakeHostOptions &opt = {})
{
    const size_t n = host.size();
    if (n == 0) { return {}; }

    // Pools: `edge` for first/last char of a label, `inner` for the rest.
    std::string edge, inner;
    for (const char c : opt.charset) {
        if (c == '.') { continue; }
        if (c != '-') { edge.push_back(c); }
        if (c != '-' || opt.allow_hyphens) { inner.push_back(c); }
    }
    if (edge.empty()) {
        return std::string(host);// nothing valid to generate from
    }

    thread_local std::mt19937_64 rng{ std::random_device{}() };

    std::string out(host);
    size_t tail = 0;
    if (!opt.suffix.empty() && opt.suffix.size() <= n) {
        tail = opt.suffix.size();
        out.replace(n - tail, tail, opt.suffix);
    } else if (opt.keep_tld) {
        if (const size_t p = host.rfind('.'); p != std::string_view::npos) { tail = n - p; }
    }
    const size_t fill = n - tail;

    auto pick = [&](const std::string &pool) {
        return pool[std::uniform_int_distribution<size_t>(0, pool.size() - 1)(rng)];
    };

    // Retry in the (unlikely) case the result equals the real host.
    for (int attempt = 0; attempt < 8; ++attempt) {
        for (size_t i = 0; i < fill; ++i) {
            if (opt.keep_dots && host[i] == '.') {
                out[i] = '.';
                continue;
            }
            const bool start = i == 0 || (opt.keep_dots && host[i - 1] == '.');
            const bool end = i + 1 == n || (i + 1 >= fill ? out[i + 1] == '.' : opt.keep_dots && host[i + 1] == '.');
            out[i] = pick((start || end) ? edge : inner);
        }
        if (out != host) { break; }
    }
    return out;
}

void HostFakeSplit::process_fake(const ModifyContext &ctx, Packet &fake_packet, const std::string_view fake_host)
{
    fake_packet.is_fake_blob = true;
    fake_packet.action.action = PacketAction::Action::SEND;
    fake_packet.action.packet_id = 0;
    std::memcpy(std::next(fake_packet.packet.data(), fake_packet.payload_offset), fake_host.data(), fake_host.size());
    calc_packet_checksum(fake_packet);

    // VERY nasty hack
    std::array<Packet, 1> packets{ std::move(fake_packet) };

    if (args_.badcksum) { fooling::badchecksum(packets, ctx.conn.get().get_l4_proto()); }

    if (args_.seq_offset.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::sequence_offset(packets, args_.seq_offset.value());
        } else {
            SPDLOG_ERROR("Seq. Offset is defined but the L4 protocol is not TCP");
        }
    }

    if (args_.ts_offset.has_value()) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::timestamp_offset(packets, args_.ts_offset.value());
        } else {
            SPDLOG_WARN("TS Offset is defined but the protocol is not TCP");
        }
    }

    if (args_.tcp_md5) {
        if (ctx.conn.get().get_l4_proto() == IPPROTO_TCP) {
            fooling::tcp_md5(packets);
        } else {
            SPDLOG_ERROR("TCP MD5 is used only for TCP");
        }
    }

    if (args_.ip_ttl.has_value()) { fooling::ip_ttl(packets, args_.ip_ttl.value()); }

    fake_packet = std::move(packets.front());
}

void HostFakeSplit::modify(std::vector<Packet> &packets, ModifyContext &ctx)
{
    const std::array<Position, 2> positions{
        Position{ .arg = std::string{ Markers::HOSTSTART_STR }, .operation = Position::Operation::None, .offset = 0 },
        Position{ .arg = std::string{ Markers::HOSTEND_STR }, .operation = Position::Operation::None, .offset = 0 },
    };

    for (const auto &pos : positions) {
        auto filtered_packets =
            std::ranges::views::filter(packets, [](const Packet &packet) { return !packet.is_fake_blob; });

        auto res = split::split(filtered_packets, pos, ctx.markers, ctx.conn.get().payload_proto());
        if (!res) {
            SPDLOG_WARN("Wasn't able to split packet at {}:{}, because: {}", pos.arg, pos.offset, res.error());
        }
    }

    auto filtered_packets =
        std::ranges::views::filter(packets, [](const Packet &packet) { return !packet.is_fake_blob; });

    auto [view_iter, offset] = split::helpers::find_packet_by_offset(filtered_packets, ctx.markers.hoststart.value());
    auto iter = view_iter.base();

    const std::string_view real_host{ reinterpret_cast<const char *>(std::next(ctx.full_payload.data(),
                                          static_cast<std::ptrdiff_t>(ctx.markers.hoststart.value()))),
        ctx.markers.hostend.value() - ctx.markers.hoststart.value() };
    const auto fake_host =
        generate_hostname(real_host, { .charset = args_.tl_charset.value_or("abcdefghijklmnopqrstuvwxyz"), .suffix = args_.tl_suffix.value_or(std::string{}) });

    const PacketView view = parse_packet_view(*iter);
    auto fake_packet = create_packet_from(view,
        std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t *>(fake_host.data()), fake_host.size()));

    process_fake(ctx, fake_packet, fake_host);

    const auto insert_n = args_.repeats.value_or(1);
    for (auto i = 0; i < insert_n; ++i) {
        iter = packets.insert(iter, fake_packet);
        std::advance(iter, 1);
    }
    std::advance(iter, 1);
    for (auto i = 0; i < insert_n; ++i) { iter = packets.insert(iter, fake_packet); }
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

    const auto *tl_charset_node = table->get("tl_charset");
    if (tl_charset_node != nullptr) {
        if (!tl_charset_node->is_string()) { throw std::runtime_error("tl_charset must be a string"); }

        const auto str = tl_charset_node->as_string()->get();
        args_.tl_charset.emplace(str);
    }

    const auto *tl_suffix_node = table->get("tl_suffix");
    if (tl_suffix_node != nullptr) {
        if (!tl_suffix_node->is_string()) { throw std::runtime_error("tl_charset must be a string"); }

        const auto str = tl_suffix_node->as_string()->get();
        args_.tl_suffix.emplace(str);
    }
}