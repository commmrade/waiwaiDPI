#include "classify/udp/quic_classifier.hpp"

#include <cstddef>
#include <cstdint>
#include <exception>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    const std::vector<std::uint8_t> payload(data, data + size);
    QuicClassifier classifier;
    try {
        static_cast<void>(classifier.classify(payload));
    } catch (const std::exception &) {
        // Invalid and truncated QUIC packets are expected fuzz inputs.
    }

    return 0;
}
