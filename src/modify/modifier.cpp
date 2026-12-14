//
// Created by klewy on 8/31/26.
//

#define SPDLOG_ACTIVE_LEVEL SPDLOG_LEVEL_TRACE
#include "modifier.hpp"
#include "common.hpp"
#include <algorithm>
#include <ranges>
#include <spdlog/spdlog.h>
#include <vector>

bool Modifier::filter(const std::vector<Packet> &packets, std::span<const std::uint8_t> full_payload, const Markers &markers)
{
    // if (ips_.has_value()) {
        // if (!std::ranges::contains(ips_.value(), packets.front().network_hdr()->saddr)) { return false; }
    // }
    if (hosts_.has_value()) {
        if (!markers.hoststart.has_value() || !markers.hostend.has_value()) { return true; }

        const auto host_len = static_cast<std::size_t>(markers.hostend.value() - markers.hoststart.value());
        const std::string_view host{reinterpret_cast<const char*>(full_payload.data()), host_len};

        if (!std::ranges::contains(hosts_.value(), host)) { return false; }
    }

    return true;
}

void Modifier::modify(std::vector<Packet> &vec, const Connection &conn)
{
    auto filtered_packets = std::ranges::views::filter(vec, [](const Packet &packet) {
        return !packet.is_fake_blob;
    });

    auto full_payload = concat(filtered_packets, conn.payload_proto());
    const auto markers = find_markers(full_payload, conn.payload_proto());

    if (!markers) {
        SPDLOG_WARN("Modifier: could not find markers, aborting");
        return;
    }

    if (!filter(vec, full_payload, markers.value())) { return; }

    ModifyContext ctx{
        .full_payload = full_payload,
        .markers = markers.value(),
        .conn = conn,
    };

    for (auto &modifier : modifiers_) {
        if (!modifier->matches(vec, conn)) { continue; }

        modifier->modify(vec, ctx);
    }
}