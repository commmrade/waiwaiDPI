//
// Created by klewy on 8/10/26.
//

#ifndef WAIWAIDPI_CONN_TRACKER_HPP
#define WAIWAIDPI_CONN_TRACKER_HPP
#include "net/packet_view.hpp"
#include "net/protocol.hpp"
#include "reassembler.hpp"
#include "util/hash.hpp"
#include "net/ip.hpp"
#include <chrono>
#include <cstdint>
#include <cstring>
#include <map>
#include <span>
#include <unordered_map>
#include <vector>


struct mnl_socket;
class Connection
{
public:
    struct Tcp
    {
        enum class TcpState { UNKNOWN, SYN, ESTAB, FIN, CLOSED };
        TcpState state{ TcpState::UNKNOWN };
        std::uint32_t cur_seq{};

        // helpers
        std::uint32_t expected_seq{};

        int mss{536}; // According to RFC xxxx, TCP Default MSS is 536 bytes (for ip)
    };
    struct Udp
    {
    };

private:
    std::size_t pl_bytes_transfered_{ 0 };
    std::size_t packet_count_{ 0 };

    mutable std::optional<int> mtu_;

    std::chrono::time_point<std::chrono::system_clock> last_packet_time_;

    L7Proto payload_proto_{ L7Proto::UNKNOWN };

    IpAddr saddr_;

    std::uint8_t l4_proto_{};
    std::variant<std::monostate, Tcp, Udp> l4_state_;

    bool is_done_{ false };// should this connection be handled later on? FIX: TEMPORARY (hopefully)

    Reassembler reasm_;

    void track_tcp(const PacketView &packet);
    void track_udp(const PacketView &packet);

public:
    void track(const PacketView &packet);
    void track_transport(const PacketView &packet);

    void set_source_addr(const IpAddr& addr)
    {
        saddr_ = addr;
    }

    static constexpr auto MAX_REASM_SEGMENTS()
    {
        return 10;
    }

    [[nodiscard]] std::uint8_t get_l4_proto() const { return l4_proto_; }
    [[nodiscard]] const Tcp &get_l4_tcp() const { return std::get<1>(l4_state_); }
    [[nodiscard]] const Udp &get_l4_udp() const { return std::get<2>(l4_state_); }
    void set_l4_proto(const std::uint8_t proto);

    int get_mss() const;
    void set_mss(const int mss);


    void reasm_reset();
    void reasm_insert(const PacketView& pkt);
    [[nodiscard]] const std::vector<Packet> &reasm_get() const { return reasm_.get(); }


    [[nodiscard]] std::size_t bytes_transfered() const { return pl_bytes_transfered_; }
    void set_bytes_transfered(const std::size_t bytes) { pl_bytes_transfered_ = bytes; }

    [[nodiscard]] std::size_t packet_count() const { return packet_count_; }
    void count_packet() { ++packet_count_; }

    [[nodiscard]] auto get_last_packet_time() const { return last_packet_time_; }
    void update_last_packet_time(const std::chrono::time_point<std::chrono::system_clock> time)
    {
        last_packet_time_ = time;
    }

    [[nodiscard]] L7Proto payload_proto() const { return payload_proto_; }
    void set_payload_proto(const L7Proto proto) { payload_proto_ = proto; }

    [[nodiscard]] bool is_done() const { return is_done_; }
    void set_done(bool value) { is_done_ = value; }
};



struct FlowKey
{
    std::uint16_t net_proto;
    IpAddr src, dst;
    std::uint16_t sport{}, dport{};
    std::uint8_t ts_proto;

    bool operator==(const FlowKey&) const = default;
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const noexcept
    {
        std::size_t seed = 0;
        hash_addr(seed, k.src);
        hash_addr(seed, k.dst);
        hash_combine(seed, k.sport);
        hash_combine(seed, k.dport);
        hash_combine(seed, k.ts_proto);
        hash_combine(seed, k.net_proto);
        return seed;
    }

private:
    static void hash_addr(std::size_t& seed, const IpAddr& a) noexcept
    {
        std::array<std::uint64_t, 2> w{};
        std::memcpy(w.data(), a.bytes.data(), 16);
        hash_combine(seed, w[0]);
        hash_combine(seed, w[1]);
    }
};

class ConnTracker
{
private:
    std::unordered_map<FlowKey, Connection, FlowKeyHash> conns_;

    // TODO: make it per conn.
    static int timeout_for_tcp_state(const Connection::Tcp::TcpState state);
public:
    void clear_dead_connections(mnl_socket* sock, const std::uint32_t queue_num);

    Connection* get_conn(const FlowKey& key);

    std::size_t count() const
    {
        return conns_.size();
    }
};

#endif// WAIWAIDPI_CONN_TRACKER_HPP
