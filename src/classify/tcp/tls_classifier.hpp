//
// Created by klewy on 8/15/26.
//

#ifndef WAIWAIDPI_TLS_CLASSIFIER_HPP
#define WAIWAIDPI_TLS_CLASSIFIER_HPP

#include "classify/classifier.hpp"

class Connection;
class TlsHandshakeClassifier final : public PayloadClassifier
{
public:
    std::expected<ClassifyResult, std::string> classify(const std::vector<std::uint8_t> &payload) override;
    [[nodiscard]] constexpr L7Proto protocol() const override { return L7Proto::TLS; }

    // For profile building
    [[nodiscard]] static constexpr std::string_view name() { return std::string_view{ "tls_handshake_classifier" }; }
    [[nodiscard]] static constexpr int transport_protocol() { return IPPROTO_TCP; }
};

#endif// WAIWAIDPI_TLS_CLASSIFIER_HPP
