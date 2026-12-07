//
// Created by klewy on 12/1/26.
//

#include "nftables.hpp"


#include <array>
#include <cstdint>
#include <arpa/inet.h>
#include <libmnl/libmnl.h>
#include <libnftnl/batch.h>
#include <libnftnl/chain.h>
#include <libnftnl/common.h>
#include <libnftnl/expr.h>
#include <libnftnl/rule.h>
#include <libnftnl/table.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_tables.h>
#include <memory>
#include <linux/netfilter/nf_conntrack_tuple_common.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <vector>

using table_ptr = std::unique_ptr<nftnl_table, void(*)(const nftnl_table*)>;
using chain_ptr = std::unique_ptr<nftnl_chain, void(*)(const nftnl_chain*)>;
using rule_ptr = std::unique_ptr<nftnl_rule, void(*)(const nftnl_rule*)>;
using batch_ptr = std::unique_ptr<mnl_nlmsg_batch, void(*)(mnl_nlmsg_batch*)>;
using mnl_sock_ptr = std::unique_ptr<mnl_socket, void(*)(mnl_socket*)>;

static constexpr inline std::string_view DEFAULT_CHAIN_NAME = "output";

static table_ptr create_table(const std::uint32_t family, const std::string_view name) {
    table_ptr table{nftnl_table_alloc(), [](const nftnl_table* table) {
        nftnl_table_free(table);
    }};

    if (!table) {
        throw std::bad_alloc{};
    }

    nftnl_table_set_u32(table.get(), NFTNL_TABLE_FAMILY, family);
    nftnl_table_set_str(table.get(), NFTNL_TABLE_NAME, name.data());

    return table;
}

static chain_ptr create_chain(const std::uint32_t tb_family, const std::string_view tb_name, const std::string_view chain_name)
{
    chain_ptr chain{nftnl_chain_alloc(), [](const nftnl_chain* chain) {
        nftnl_chain_free(chain);
    }};

    if (!chain) {
        throw std::bad_alloc{};
    }

    nftnl_chain_set_str(chain.get(), NFTNL_CHAIN_TABLE, tb_name.data());
    nftnl_chain_set_str(chain.get(), NFTNL_CHAIN_NAME, chain_name.data());
    nftnl_chain_set_u32(chain.get(), NFTNL_CHAIN_FAMILY, tb_family);

    nftnl_chain_set_str(chain.get(), NFTNL_CHAIN_TYPE, "filter");
    nftnl_chain_set_u32(chain.get(), NFTNL_CHAIN_HOOKNUM, NF_INET_LOCAL_OUT);

    const std::int32_t prio = 0;
    nftnl_chain_set_data(chain.get(), NFTNL_CHAIN_PRIO, &prio, sizeof(prio));

    return chain;
}

static rule_ptr create_rule(const std::uint32_t tb_fam, const std::string_view tb_name, const std::string_view chain_name)
{
    rule_ptr rule{nftnl_rule_alloc(), [](const nftnl_rule* chain) {
        nftnl_rule_free(chain);
    }};

    if (!rule) {
        throw std::bad_alloc{};
    }

    nftnl_rule_set_u32(rule.get(), NFTNL_RULE_FAMILY, tb_fam);
    nftnl_rule_set_str(rule.get(), NFTNL_RULE_TABLE, tb_name.data());
    nftnl_rule_set_str(rule.get(), NFTNL_RULE_CHAIN, chain_name.data());

    return rule;
}

static std::uint16_t get_family_from_str(const std::string_view family)
{
    if (family == "inet") {
        return NFPROTO_INET;
    } else if (family == "ipv4") {
        return NFPROTO_IPV4;
    } else {
        return NFPROTO_IPV6;
    }
}

void NfTables::send(const void *req, const std::size_t size)
{
    mnl_sock_ptr const sock{mnl_socket_open(NETLINK_NETFILTER), [](mnl_socket* sock) {
        mnl_socket_close(sock);
    }};

    if (sock == nullptr) {
        throw std::runtime_error("Could not open netlink_netfilter socket");
    }

    auto ret = mnl_socket_bind(sock.get(), 0, MNL_SOCKET_AUTOPID);
    if (ret < 0) {
        throw std::runtime_error("Could not bind netlink_netfilter socket");
    }

    auto sent = mnl_socket_sendto(sock.get(), req, size);
    if (sent < 0) {
        throw std::runtime_error("Could not send via netlink_netfilter socket");
    }

    std::array<char, 1024> buf{};
    auto read = mnl_socket_recvfrom(sock.get(), buf.data(), buf.size());
    if (read < 0) {
        throw std::runtime_error("Could not receive via netlink_netfilter socket");
    }
}

NfTables::NfTables(const std::string_view family) : buf_(MNL_SOCKET_BUFFER_SIZE, 0)
{
    const auto family_num = get_family_from_str(family);
    family_ = family_num;

    init();
}

NfTables::~NfTables()
{
    flush();
}

void NfTables::add_mark(const int mark)
{
    auto rule = create_rule(family_, DEFAULT_TABLE_NAME, DEFAULT_CHAIN_NAME);

    { // expressions
        nftnl_expr* meta_expr = nftnl_expr_alloc("meta");
        if (meta_expr == nullptr) {
            throw std::bad_alloc{};
        }

        nftnl_expr_set_u32(meta_expr, NFTNL_EXPR_META_DREG, NFT_REG_1);
        nftnl_expr_set_u32(meta_expr, NFTNL_EXPR_META_KEY, NFT_META_MARK);

        nftnl_rule_add_expr(rule.get(), meta_expr);

        nftnl_expr* cmp_expr = nftnl_expr_alloc("cmp");
        if (cmp_expr == nullptr) {
            throw std::bad_alloc{};
        }


        auto mark_nft = static_cast<std::uint32_t>(mark);
        mark_nft = htonl(mark_nft);
        nftnl_expr_set_u32(cmp_expr, NFTNL_EXPR_CMP_SREG, NFT_REG_1);
        nftnl_expr_set_u32(cmp_expr, NFTNL_EXPR_CMP_OP, NFT_CMP_EQ);
        nftnl_expr_set(cmp_expr, NFTNL_EXPR_CMP_DATA, &mark_nft, sizeof(mark_nft));

        nftnl_rule_add_expr(rule.get(), cmp_expr);

        nftnl_expr* imm_expr = nftnl_expr_alloc("immediate");
        if (imm_expr == nullptr) {
            throw std::bad_alloc{};
        }

        nftnl_expr_set_u32(imm_expr, NFTNL_EXPR_IMM_DREG, NFT_REG_VERDICT);
        nftnl_expr_set_u32(imm_expr, NFTNL_EXPR_IMM_VERDICT, NF_ACCEPT);

        nftnl_rule_add_expr(rule.get(), imm_expr);
    }

    batch_ptr const batch{mnl_nlmsg_batch_start(buf_.data(), buf_.size()), [](mnl_nlmsg_batch* batch) {
        mnl_nlmsg_batch_stop(batch);
    }};

    std::uint32_t seq = 0;
    nftnl_batch_begin(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    auto* nlh = nftnl_nlmsg_build_hdr(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), NFT_MSG_NEWRULE, family_, NLM_F_CREATE | NLM_F_ACK, seq);
    nftnl_rule_nlmsg_build_payload(nlh, rule.get());
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    nftnl_batch_end(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());

    send(mnl_nlmsg_batch_head(batch.get()), mnl_nlmsg_batch_size(batch.get()));
}
void NfTables::add_filter(const std::uint8_t ts_proto,
    const std::uint16_t dport,
    const std::size_t packets_n,
    const std::uint32_t queue_num)
{
    auto rule = create_rule(family_, DEFAULT_TABLE_NAME, DEFAULT_CHAIN_NAME);

    { // expressions
        nftnl_expr* meta = nftnl_expr_alloc("meta");
        nftnl_expr_set_u32(meta, NFTNL_EXPR_META_KEY, NFT_META_L4PROTO);
        nftnl_expr_set_u32(meta, NFTNL_EXPR_META_DREG, NFT_REG_1);
        nftnl_rule_add_expr(rule.get(), meta);

        nftnl_expr* cmp = nftnl_expr_alloc("cmp");
        uint8_t proto = ts_proto;
        nftnl_expr_set_u32(cmp, NFTNL_EXPR_CMP_SREG, NFT_REG_1);
        nftnl_expr_set_u32(cmp, NFTNL_EXPR_CMP_OP, NFT_CMP_EQ);
        nftnl_expr_set(cmp, NFTNL_EXPR_CMP_DATA, &proto, sizeof(proto));
        nftnl_rule_add_expr(rule.get(), cmp);

        nftnl_expr* pl_expr = nftnl_expr_alloc("payload");
        if (pl_expr == nullptr) {
            throw std::bad_alloc{};
        }

        nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_DREG, NFT_REG_1); // where to save data. then it will be used as a SREG for CMP expression
        if (ts_proto == IPPROTO_TCP) {
            nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER);
            nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_OFFSET, offsetof(tcphdr, dest));
            nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_LEN, sizeof(tcphdr::dest));
        } else {
            nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_BASE, NFT_PAYLOAD_TRANSPORT_HEADER);
            nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_OFFSET, offsetof(udphdr, dest));
            nftnl_expr_set_u32(pl_expr, NFTNL_EXPR_PAYLOAD_LEN, sizeof(udphdr::dest));
        }

        nftnl_rule_add_expr(rule.get(), pl_expr);

        nftnl_expr* cmp_expr = nftnl_expr_alloc("cmp");
        if (cmp_expr == nullptr) {
            throw std::bad_alloc{};
        }

        const auto port = htons(dport);
        nftnl_expr_set_u32(cmp_expr, NFTNL_EXPR_CMP_SREG, NFT_REG_1);
        nftnl_expr_set_u32(cmp_expr, NFTNL_EXPR_CMP_OP, NFT_CMP_EQ);
        nftnl_expr_set(cmp_expr, NFTNL_EXPR_CMP_DATA, &port, sizeof(port));

        nftnl_rule_add_expr(rule.get(), cmp_expr);

        nftnl_expr* ct_expr = nftnl_expr_alloc("ct");
        if (ct_expr == nullptr) {
            throw std::bad_alloc{};
        }

        nftnl_expr_set_u8(ct_expr, NFTNL_EXPR_CT_DIR, IP_CT_DIR_ORIGINAL);
        nftnl_expr_set_u32(ct_expr, NFTNL_EXPR_CT_KEY, NFT_CT_PKTS);
        nftnl_expr_set_u32(ct_expr, NFTNL_EXPR_CT_DREG, NFT_REG_1);

        nftnl_rule_add_expr(rule.get(), ct_expr);

        nftnl_expr* pkt_cmp_expr = nftnl_expr_alloc("cmp");
        if (pkt_cmp_expr == nullptr) {
            throw std::bad_alloc{};
        }

        const auto pkt_cnt = packets_n;
        nftnl_expr_set_u32(pkt_cmp_expr, NFTNL_EXPR_CMP_SREG, NFT_REG_1);
        nftnl_expr_set_u32(pkt_cmp_expr, NFTNL_EXPR_CMP_OP, NFT_CMP_LTE);
        nftnl_expr_set(pkt_cmp_expr, NFTNL_EXPR_CMP_DATA, &pkt_cnt, sizeof(pkt_cnt));

        nftnl_rule_add_expr(rule.get(), pkt_cmp_expr);

        nftnl_expr* q_expr = nftnl_expr_alloc("queue");
        if (q_expr == nullptr) {
            throw std::bad_alloc{};
        }

        nftnl_expr_set_u16(q_expr, NFTNL_EXPR_QUEUE_NUM, static_cast<std::uint16_t>(queue_num));
        nftnl_expr_set_u16(q_expr, NFTNL_EXPR_QUEUE_FLAGS, NFT_QUEUE_FLAG_BYPASS);

        nftnl_rule_add_expr(rule.get(), q_expr);
    }

    batch_ptr const batch{mnl_nlmsg_batch_start(buf_.data(), buf_.size()), [](mnl_nlmsg_batch* batch) {
        mnl_nlmsg_batch_stop(batch);
    }};

    std::uint32_t seq = 0;
    nftnl_batch_begin(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    auto* nlh = nftnl_nlmsg_build_hdr(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), NFT_MSG_NEWRULE, family_, NLM_F_CREATE | NLM_F_APPEND | NLM_F_ACK, seq);
    nftnl_rule_nlmsg_build_payload(nlh, rule.get());
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    nftnl_batch_end(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());

    send(mnl_nlmsg_batch_head(batch.get()), mnl_nlmsg_batch_size(batch.get()));

}

void NfTables::init()
{
    batch_ptr const batch{mnl_nlmsg_batch_start(buf_.data(), buf_.size()), [](mnl_nlmsg_batch* batch) {
        mnl_nlmsg_batch_stop(batch);
    }};

    std::uint32_t seq = 0;
    nftnl_batch_begin(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    auto table = create_table(family_, DEFAULT_TABLE_NAME);
    auto* nlh = nftnl_nlmsg_build_hdr(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), NFT_MSG_NEWTABLE, family_, NLM_F_CREATE | NLM_F_ACK, seq);
    nftnl_table_nlmsg_build_payload(nlh, table.get());
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    auto chain = create_chain(family_, DEFAULT_TABLE_NAME, DEFAULT_CHAIN_NAME);
    nlh = nftnl_nlmsg_build_hdr(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), NFT_MSG_NEWCHAIN, family_, NLM_F_CREATE | NLM_F_ACK, seq);
    nftnl_chain_nlmsg_build_payload(nlh, chain.get());
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    nftnl_batch_end(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());

    send(mnl_nlmsg_batch_head(batch.get()), mnl_nlmsg_batch_size(batch.get()));
}

void NfTables::flush()
{
    batch_ptr const batch{mnl_nlmsg_batch_start(buf_.data(), buf_.size()), [](mnl_nlmsg_batch* batch) {
        mnl_nlmsg_batch_stop(batch);
    }};

    std::uint32_t seq = 0;
    nftnl_batch_begin(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    auto table = create_table(family_, DEFAULT_TABLE_NAME);

    auto* nlh = nftnl_nlmsg_build_hdr(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), NFT_MSG_DELTABLE, family_, NLM_F_CREATE | NLM_F_ACK, seq);
    nftnl_table_nlmsg_build_payload(nlh, table.get());
    mnl_nlmsg_batch_next(batch.get());
    ++seq;

    nftnl_batch_end(static_cast<char*>(mnl_nlmsg_batch_current(batch.get())), seq);
    mnl_nlmsg_batch_next(batch.get());

    send(mnl_nlmsg_batch_head(batch.get()), mnl_nlmsg_batch_size(batch.get()));
}
