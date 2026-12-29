//
// Created by klewy on 8/10/26.
//

#ifndef WAIWAIDPI_PROTOCOL_HPP
#define WAIWAIDPI_PROTOCOL_HPP
#include <cstdint>
#include <stdexcept>
#include <string_view>

enum class L7Proto : std::uint8_t {
    UNKNOWN,// Unknown payload, but packets may be modified
    EMPTY,
    // REASSEMBLING, // In this case payload isn't assembled and packets should be held, packets can't be modified
    HTTP,
    TLS,
    QUIC
};

inline L7Proto string_to_proto(const std::string_view str)
{
    if (str == "tls") {
        return L7Proto::TLS;
    } else if (str == "http") {
        return L7Proto::HTTP;
    } else if (str == "quic_initial") {
        return L7Proto::QUIC;
    } else if (str == "empty") {
        return L7Proto::EMPTY;
    } else if (str == "unknown") {
        return L7Proto::UNKNOWN;
    } else {
        throw std::runtime_error{ "Can't convert this string to proto" };
    }
}

#endif// WAIWAIDPI_PROTOCOL_HPP
