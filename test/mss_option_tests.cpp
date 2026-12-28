#include "net/helper.hpp"

#include <catch2/catch_all.hpp>
#include <netinet/tcp.h>

namespace {
std::vector<std::uint8_t> tcp_bytes(std::initializer_list<std::uint8_t> options = {})
{
    std::vector<std::uint8_t> bytes(sizeof(tcphdr), 0);
    bytes.insert(bytes.end(), options.begin(), options.end());
    return bytes;
}
}

TEST_CASE("MSS option parser reports no option when options are absent", "[mss_option]")
{
    const auto bytes = tcp_bytes();
    const auto result = parse_mss_opt(bytes);
    REQUIRE_FALSE(result.has_value());
}

TEST_CASE("MSS option parser reads MSS after NOP and unrelated options", "[mss_option]")
{
    const auto bytes = tcp_bytes({ 1, 3, 3, 7, 2, 4, 0x05, 0xdc });
    const auto result = parse_mss_opt(bytes);
    REQUIRE(result == 1500);
}

TEST_CASE("MSS option parser reports no MSS when none is present", "[mss_option]")
{
    const auto bytes = tcp_bytes({ 1, 1, 3, 2, 0xaa, 0xbb });
    const auto result = parse_mss_opt(bytes);
    REQUIRE_FALSE(result.has_value());
}

TEST_CASE("MSS option parser rejects truncated and malformed options", "[mss_option]")
{
    SECTION("single trailing option byte")
    {
        const auto bytes = tcp_bytes({ 1 });
        const auto result = parse_mss_opt(bytes);
        REQUIRE_FALSE(result.has_value());
    }

    SECTION("unrelated option extends beyond the available bytes")
    {
        const auto bytes = tcp_bytes({ 3, 5, 0xaa });
        const auto result = parse_mss_opt(bytes);
        REQUIRE_FALSE(result.has_value());
    }

    SECTION("MSS option has an invalid length")
    {
        const auto bytes = tcp_bytes({ 2, 3, 0x05 });
        const auto result = parse_mss_opt(bytes);
        REQUIRE_FALSE(result.has_value());
    }
}

TEST_CASE("MSS option parser handles zero-length unrelated option", "[mss_option]")
{
    const auto bytes = tcp_bytes({ 3, 0 });
    bool threw = false;
    try {
        static_cast<void>(parse_mss_opt(bytes));
    } catch (const std::runtime_error &) {
        threw = true;
    }
    REQUIRE(threw);
}
