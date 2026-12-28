#include "../src/net/quic.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    try {
        static_cast<void>(parse_quic(std::span<const std::uint8_t>{ data, size }));
    } catch (const std::exception &) {
        // Malformed or truncated QUIC headers are expected inputs for this target.
    }

    return 0;
}
