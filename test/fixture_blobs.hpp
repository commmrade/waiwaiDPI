//
// Test fixture files.
//

#ifndef WAIWAIDPI_FIXTURE_BLOBS_HPP
#define WAIWAIDPI_FIXTURE_BLOBS_HPP

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <toml++/toml.hpp>
#include <vector>

inline std::vector<std::uint8_t> read_fixture_blob(std::string_view name)
{
    const auto path = std::filesystem::path{ TEST_FIXTURES_DIR } / name;
    std::ifstream file(path, std::ios::binary);
    if (!file) { throw std::runtime_error("Cannot open fixture: " + path.string()); }

    return { std::istreambuf_iterator<char>{ file }, std::istreambuf_iterator<char>{} };
}

inline void resolve_fixture_blobs(toml::table &profile)
{
    auto *modifiers = profile.get_as<toml::array>("modifiers");
    if (!modifiers) { return; }

    for (auto &node : *modifiers) {
        auto *modifier = node.as_table();
        if (!modifier) { continue; }
        const auto *blob_node = modifier->get("fake_blob");
        const auto *blob = blob_node ? blob_node->as_string() : nullptr;
        if (!blob) { continue; }

        constexpr std::string_view prefix = "fixture:";
        const auto &value = blob->get();
        if (!value.starts_with(prefix)) { continue; }

        const auto bytes = read_fixture_blob(std::string_view{ value }.substr(prefix.size()));
        constexpr char hex[] = "0123456789abcdef";
        std::string encoded = "0x";
        encoded.reserve(2 + bytes.size() * 2);
        for (const auto byte : bytes) {
            encoded.push_back(hex[byte >> 4]);
            encoded.push_back(hex[byte & 0x0f]);
        }
        modifier->insert_or_assign("fake_blob", std::move(encoded));
    }
}

#endif// WAIWAIDPI_FIXTURE_BLOBS_HPP
