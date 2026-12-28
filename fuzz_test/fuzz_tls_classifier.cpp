#include "classify/tcp/tls_classifier.hpp"

#include <cstddef>
#include <cstdint>
#include <vector>

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t *data, const std::size_t size)
{
    const std::vector<std::uint8_t> payload(data, data + size);
    TlsHandshakeClassifier classifier;
    static_cast<void>(classifier.classify(payload));
    return 0;
}
