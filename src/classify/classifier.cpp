//
// Created by klewy on 8/10/26.
//


#include "classify/classifier.hpp"
#include "../modify/common.hpp"
#include "conntrack/conn_tracker.hpp"
#include <cassert>
#include <cstdint>
#include <cstring>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <print>
#include <spdlog/spdlog.h>

void Classifier::add(std::unique_ptr<PayloadClassifier> &&classifier)
{ classifiers_.emplace_back(std::move(classifier)); }

std::pair<ClassifyResult, std::optional<L7Proto>> Classifier::classify(const std::vector<Packet> &packets)
{
    // TCP may have holes: only the contiguous prefix is classifiable
    const bool is_tcp = !packets.empty() && packets.front().transport.proto == IPPROTO_TCP;
    const auto full_payload = is_tcp ? concat_tcp(packets) : concat_sorted(packets);

    int reasm_counter = 0;
    for (const auto &classifier : classifiers_) {
        auto res = classifier->classify(full_payload);
        if (res) {
            switch (res.value()) {
            case ClassifyResult::DONE: {
                return { ClassifyResult::DONE, { classifier->protocol() } };
            }
            case ClassifyResult::REASSEMBLING: {
                ++reasm_counter;
                break;
            }
            default: {
                break;
            }
            }
        } else {
            SPDLOG_WARN("Was not able to classify a packet: {}", res.error());
        }
    }

    if (reasm_counter > 0) { return { ClassifyResult::REASSEMBLING, std::nullopt }; }

    return { ClassifyResult::ERROR, std::nullopt };
}