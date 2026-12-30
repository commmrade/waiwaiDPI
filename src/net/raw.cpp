//
// Created by klewy on 12/30/26.
//

#include "raw.hpp"
#include "sys/socket.h"
#include <cstdio>
#include <cstdlib>
#include <netinet/in.h>
#include <sys/socket.h>

int create_raw(const int family, const int mark)
{
    int raw_sock = socket(family, SOCK_RAW, IPPROTO_RAW);
    if (raw_sock < 0) {
        return raw_sock;
    }

    int enable = 1;
    int ret = setsockopt(raw_sock, family == AF_INET ? IPPROTO_IP : IPPROTO_IPV6, family == AF_INET ? IP_HDRINCL : IPV6_HDRINCL, &enable, sizeof(enable));
    if (ret < 0) {
        return ret;
    }

    ret = setsockopt(raw_sock, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    if (ret < 0) {
        return ret;
    }

    return raw_sock;
}