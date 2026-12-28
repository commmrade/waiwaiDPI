#include "net/helper.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <span>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    try {
        static_cast<void>(parse_mss_opt(std::span<const std::uint8_t>{ data, size }));
    } catch (const std::exception &) {
        // The parser may reject malformed option sequences.
    }

    return 0;
}
