//
// Created by klewy on 12/28/26.
//

#include "../src/net/packet_view.hpp"
#include <stddef.h>
#include <stdint.h>

static void parse_packet(const uint8_t *data, size_t data_size)
{
    const std::span<const std::uint8_t> span{ data, data_size };
    try {
        const auto pkt = parse_packet_view(span, ETH_P_IP);
    } catch (const std::exception &ex) {
        // shit happens
        (void)ex;
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    parse_packet(data, size);
    return 0;
}
