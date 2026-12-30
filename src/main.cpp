#include "argh.h"
#include "classify/classifier.hpp"
#include "config/profile.hpp"
#include "conntrack/conn_tracker.hpp"
#include "net/consts.hpp"
#include "net/raw.hpp"
#include "sys/nfq.hpp"
#include <arpa/inet.h>
#include <cassert>
#include <csignal>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <libmnl/libmnl.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <memory>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <print>
#include <spdlog/spdlog.h>
#include <toml++/toml.hpp>

struct Context
{
    mnl_socket *sock{ nullptr };
    std::unordered_map<std::pair<std::uint16_t, int>, Profile, pair_hash> *profiles;
    ConnTracker *tracker{ nullptr };

    int raw_sock_v4;
    int raw_sock_v6;

    std::uint32_t queue_number;
};

void print_packet_info(const PacketView &pkt)
{
    std::array<char, INET6_ADDRSTRLEN> ip_src{};
    std::array<char, INET6_ADDRSTRLEN> ip_dst{};
    bool is_v6 = false;

    std::visit(
        [&](const auto *hdr) {
            using T = std::remove_cvref_t<decltype(*hdr)>;
            if constexpr (std::is_same_v<T, iphdr>) {
                inet_ntop(AF_INET, &hdr->saddr, ip_src.data(), ip_src.size());
                inet_ntop(AF_INET, &hdr->daddr, ip_dst.data(), ip_dst.size());
            } else {
                is_v6 = true;
                inet_ntop(AF_INET6, &hdr->ip6_src, ip_src.data(), ip_src.size());
                inet_ntop(AF_INET6, &hdr->ip6_dst, ip_dst.data(), ip_dst.size());
            }
        },
        pkt.network.hdr);

    // IPv6 addresses need brackets to disambiguate from the port separator
    const auto fmt_addr = [is_v6](
                              const char *addr) { return is_v6 ? std::string("[") + addr + "]" : std::string(addr); };

    SPDLOG_INFO("Got a packet with id {} of size {}. {}:{} -> {}:{}",
        pkt.packet_id,
        pkt.packet.size(),
        fmt_addr(ip_src.data()),
        pkt.get_source_port(),
        fmt_addr(ip_dst.data()),
        pkt.get_dest_port());
}

int cb_loop(const struct nlmsghdr *nlh, void *data)
{
    auto *ctx = static_cast<Context *>(data);

    const nfgenmsg *genmsg = static_cast<nfgenmsg *>(mnl_nlmsg_get_payload(nlh));
    assert(genmsg);

    std::array<nlattr *, NFQA_MAX + 1> attrs{};
    int ret = nfq_nlmsg_parse(nlh, attrs.data());
    if (ret < 0) {
        perror("nfq_nlmsg_parse");
        return MNL_CB_ERROR;
    }

    assert(attrs[NFQA_PACKET_HDR]);
    const auto *pkt_hdr = static_cast<const nfqnl_msg_packet_hdr *>(mnl_attr_get_payload(attrs[NFQA_PACKET_HDR]));
    if (!pkt_hdr) {
        std::println(std::cerr, "No packet header");
        return MNL_CB_ERROR;
    }
    // pkt_hdr contains network protocol field (hw_protocol)

    assert(attrs[NFQA_PAYLOAD]);
    const std::size_t packet_len = mnl_attr_get_payload_len(attrs[NFQA_PAYLOAD]);
    std::span<const std::uint8_t> const packet_buf{
        static_cast<std::uint8_t *>(mnl_attr_get_payload(attrs[NFQA_PAYLOAD])), packet_len
    };

    auto packet = parse_packet_view(packet_buf, ntohs(pkt_hdr->hw_protocol));
    packet.packet_id = ntohl(pkt_hdr->packet_id);

    print_packet_info(packet);

    auto [src, dst] = std::visit(
        [](const auto *hdr) -> std::pair<IpAddr, IpAddr> {
            using T = std::remove_cvref_t<decltype(*hdr)>;
            if constexpr (std::is_same_v<T, iphdr>) {
                return { IpAddr::from_v4(hdr->saddr), IpAddr::from_v4(hdr->daddr) };
            } else {
                return { IpAddr::from_v6(hdr->ip6_src.s6_addr), IpAddr::from_v6(hdr->ip6_dst.s6_addr) };
            }
        },
        packet.network.hdr);
    auto *conn = ctx->tracker->get_conn(FlowKey{
        .net_proto = pkt_hdr->hw_protocol,
        .src = src,
        .dst = dst,
        .sport = packet.get_source_port(),
        .dport = packet.get_dest_port(),
        .ts_proto = packet.transport.proto,
    });

    conn->track(packet);

    if (!packet.payload.empty() && !conn->is_done()) {

        auto profile_iter = ctx->profiles->find({ packet.get_dest_port(), packet.transport.proto });
        assert(profile_iter != (*ctx->profiles).end());
        auto &profile = profile_iter->second;

        for (const auto id : conn->reasm_insert(packet)) {
            SPDLOG_DEBUG("Packet with id {} is redundant, DROPped", id);
            if (send_verdict(ctx->sock, ctx->queue_number, id, NF_DROP) < 0) { perror("send drop failed, dont stop"); }
        }

        auto packets = conn->reasm_get();

        assert(!packets.empty());
        auto res = profile.classifier.classify(packets);
        if (res.first == ClassifyResult::DONE) {
            conn->set_payload_proto(res.second.value());
            conn->reasm_reset();

            profile.modifier.modify(packets, *conn);

            for (const auto &send_pkt : packets) {
                switch (send_pkt.action.action) {
                case PacketAction::Action::ACCEPT: {
                    assert(send_pkt.action.packet_id);
                    SPDLOG_DEBUG("Packet with id {} is ACCEPTed", send_pkt.action.packet_id);
                    ret = send_verdict(ctx->sock, ctx->queue_number, send_pkt.action.packet_id, NF_ACCEPT);
                    if (ret < 0) { perror("send accept failed, but dont stop"); }
                    break;
                }
                case PacketAction::Action::DROP: {
                    SPDLOG_DEBUG("Packet with id {} is DROPped", send_pkt.action.packet_id);
                    ret = send_verdict(ctx->sock, ctx->queue_number, send_pkt.action.packet_id, NF_DROP);
                    if (ret < 0) { perror("send drop failed, dont stop"); }
                    break;
                }
                case PacketAction::Action::DROP_AND_SEND: {
                    ret = send_verdict(ctx->sock, ctx->queue_number, send_pkt.action.packet_id, NF_DROP);
                    if (ret < 0) { perror("send drop failed, dont stop"); }
                    [[fallthrough]];
                }
                case PacketAction::Action::SEND: {
                    SPDLOG_DEBUG("Packet with id {} is SEND/DROP_AND_SEND", send_pkt.action.packet_id);

                    auto send_raw = [](int socket, const void* buf, const std::size_t buf_len, const void* dest_addr, const socklen_t dest_addr_len) {
                        const auto sent = sendto(socket, buf, buf_len, 0, static_cast<const struct sockaddr *>(dest_addr), dest_addr_len);
                        if (sent < 0) {
                            std::perror("could not send a packet");
                        }
                    };

                    if (send_pkt.network.proto == ETH_P_IP) {
                        const auto *ip_hdr = reinterpret_cast<const iphdr *>(send_pkt.packet.data());

                        sockaddr_in dest_addr{};
                        dest_addr.sin_family = AF_INET;
                        dest_addr.sin_addr.s_addr = ip_hdr->daddr;

                        send_raw(ctx->raw_sock_v4,
                            send_pkt.packet.data(),
                            send_pkt.packet.size(),
                            &dest_addr,
                            sizeof(dest_addr));

                    } else if (send_pkt.network.proto == ETH_P_IPV6) {
                        const auto *ip_hdr = reinterpret_cast<const ip6_hdr *>(send_pkt.packet.data());

                        sockaddr_in6 dest_addr{};
                        dest_addr.sin6_family = AF_INET6;
                        dest_addr.sin6_addr = ip_hdr->ip6_dst;

                        send_raw(ctx->raw_sock_v6,
                            send_pkt.packet.data(),
                            send_pkt.packet.size(),
                            &dest_addr,
                            sizeof(dest_addr));
                    }
                    break;
                }
                }
            }
            conn->set_done(true);
        } else if (res.first == ClassifyResult::REASSEMBLING) {
            // Nothing for now
        } else {
            conn->set_done(true);// if error that means it probably won't be correctly classified, so just drop

            for (const auto &pkt : conn->reasm_get()) {
                SPDLOG_DEBUG("Packet {} is dropped on Error", pkt.action.packet_id);
                int ret = send_verdict(ctx->sock, ctx->queue_number, pkt.action.packet_id, NF_ACCEPT);
                if (ret < 0) { SPDLOG_WARN("Unable to accept packet with id: {}", pkt.action.packet_id); }
            }

            conn->reasm_reset();
        }
    } else {
        SPDLOG_DEBUG("Packet {} is dropped immediately (no payload or connection is done)", packet.packet_id);
        ret = send_verdict(ctx->sock, ctx->queue_number, packet.packet_id, NF_ACCEPT);
        assert(ret);
    }

    return MNL_CB_OK;
}

std::atomic<bool> running = true;
static_assert(std::atomic<bool>::is_always_lock_free && "Atomic cannot be used in signal handler on this platform");
void sig_handler([[maybe_unused]] int sig) { running.store(false); }

int main(int argc, char *argv[])
{
    struct sigaction sig;
    sig.sa_handler = sig_handler;

    int ret = ::sigaction(SIGINT, &sig, nullptr);
    if (ret < 0) { throw std::runtime_error("Could not setup signal handler"); }

#if SPDLOG_ACTIVE_LEVEL <= SPDLOG_LEVEL_DEBUG
    spdlog::set_level(spdlog::level::debug);
#endif

    argh::parser const cmdl(argc, argv);
    std::string cfg_path;
    std::uint32_t queue_number{};
    std::string family;
    std::string firewall_type;
    int mark;
    if (!(cmdl("config") >> cfg_path)) {
        throw std::runtime_error("No config path");
        return -1;
    }
    cmdl("queue-number", 1489) >> queue_number;

    cmdl("family", "inet") >> family;
    if (family != "inet" && family != "ipv4" && family != "ipv6") {
        throw std::runtime_error("Unknown value for 'family'");
    }

    cmdl("mark", 0x14) >> mark;

    cmdl("fw-type", "nftables") >> firewall_type;
    if (firewall_type != "nftables" && firewall_type != "iptables") {
        throw std::runtime_error("Unknown value for 'fw-type'");
    }

    if (!std::filesystem::exists(cfg_path)) {
        throw std::runtime_error(std::format("Such file '{}' does not exist", cfg_path));
    }
    if (queue_number > std::numeric_limits<std::uint16_t>::max()) {
        throw std::runtime_error("Such queue number cannot be used!");
    }

    auto fwall = FirewallIface::make_firewall(firewall_type, family);
    fwall->add_mark(mark);

    ConnTracker tracker{};
    auto profiles = build_profiles(cfg_path, tracker, *fwall, queue_number, family);

    ret = 0;

    int raw_sock_v4 = -1;
    int raw_sock_v6 = -1;

    if (family == "inet") {
        raw_sock_v4 = create_raw(AF_INET, mark);
        if (raw_sock_v4 < 0) {
            std::perror("create raw socket");
            return EXIT_FAILURE;
        }
        raw_sock_v6 = create_raw(AF_INET6, mark);
        if (raw_sock_v6 < 0) {
            std::perror("create raw socket");
            return EXIT_FAILURE;
        }
    } else if (family == "ipv4") {
        raw_sock_v4 = create_raw(AF_INET, mark);
        if (raw_sock_v4 < 0) {
            std::perror("create raw socket");
            return EXIT_FAILURE;
        }
    } else if (family == "ipv6") {
        raw_sock_v6 = create_raw(AF_INET6, mark);
        if (raw_sock_v6 < 0) {
            std::perror("create raw socket");
            return EXIT_FAILURE;
        }
    }

    mnl_socket *socket = mnl_socket_open(NETLINK_NETFILTER);
    if (socket == nullptr) {
        perror("mnl socket open failed");
        return EXIT_FAILURE;
    }

    ret = mnl_socket_bind(socket, 0, MNL_SOCKET_AUTOPID);
    if (ret < 0) {
        perror("mnl_socket_bind");
        return EXIT_FAILURE;
    }

    const auto port_id = mnl_socket_get_portid(socket);

    constexpr auto BUF_SIZE = std::numeric_limits<std::uint16_t>::max();
    std::array<char, BUF_SIZE> buf{};

    // bind
    nlmsghdr *hdr = nfq_nlmsg_put(buf.data(), NFQNL_MSG_CONFIG, queue_number);
    nfq_nlmsg_cfg_put_cmd(hdr, AF_INET, NFQNL_CFG_CMD_BIND);
    ssize_t sent = mnl_socket_sendto(socket, hdr, hdr->nlmsg_len);
    if (sent < 0) {
        perror("mnl_socket_sendto");
        return EXIT_FAILURE;
    }

    // configure
    hdr = nfq_nlmsg_put(buf.data(), NFQNL_MSG_CONFIG, queue_number);
    nfq_nlmsg_cfg_put_params(hdr, NFQNL_COPY_PACKET, BUF_SIZE);

    sent = mnl_socket_sendto(socket, hdr, hdr->nlmsg_len);
    if (sent < 0) {
        perror("mnl socket sendto");
        return EXIT_FAILURE;
    }

    ret = 1;
    ret = mnl_socket_setsockopt(socket, NETLINK_NO_ENOBUFS, &ret, sizeof(ret));
    if (ret < 0) {
        perror("mnl_socket_setsockopt");
        return EXIT_FAILURE;
    }

    Context ctx{};
    ctx.sock = socket;
    ctx.profiles = &profiles;
    ctx.tracker = &tracker;
    ctx.raw_sock_v4 = raw_sock_v4;
    ctx.raw_sock_v6 = raw_sock_v6;
    ctx.queue_number = queue_number;

    auto last_check_time = std::chrono::system_clock::now();

    running.store(true);
    while (running.load()) {
        ssize_t const rcvd = mnl_socket_recvfrom(socket, buf.data(), BUF_SIZE);
        if (rcvd < 0 && errno == EINTR) {
            break;
        } else if (rcvd < 0) {
            perror("mnl_socket_recvfrom");
            return EXIT_FAILURE;
        }

        ret = mnl_cb_run(buf.data(), static_cast<std::size_t>(rcvd), 0, port_id, cb_loop, static_cast<void *>(&ctx));
        if (ret < 0) {
            perror("cb run");
            return EXIT_FAILURE;
        }

        const auto now = std::chrono::system_clock::now();
        const auto dur = std::chrono::duration_cast<std::chrono::seconds>(now - last_check_time);
        if (dur.count() >= CHECK_DEAD_CONNECTIONS_INTERVAL_SECS) {
            SPDLOG_DEBUG("Deleting dead connections");
            ctx.tracker->clear_dead_connections(ctx.sock, ctx.queue_number);
            last_check_time = now;
        }
    }

    mnl_socket_close(socket);
    return EXIT_SUCCESS;
}
