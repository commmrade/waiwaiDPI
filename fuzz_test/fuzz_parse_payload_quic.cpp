#include "net/quic.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <span>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    std::map<std::uint64_t, std::vector<std::uint8_t>> crypto_chunks;
    static_cast<void>(parse_payload_quic(std::span<const std::uint8_t>{ data, size }, crypto_chunks));
    return 0;
}
