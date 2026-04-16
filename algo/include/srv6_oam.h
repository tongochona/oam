#ifndef SRV6_OAM_H
#define SRV6_OAM_H

#include <stdbool.h>
#include <stdint.h>
#include <netinet/icmp6.h>

#include "ipv6.h"


int srv6_ping(char *src_ip, char *dst_ip, char *segments[], int num_segments, int num_pings, bool oflag);
int srv6_traceroute(char *src_ip, char *dst_ip, char *segment_list[], int num_segments, bool oflag);

uint8_t *build_srv6_packet(
    int *out_len,
    struct in6_addr *src,
    struct in6_addr *dst,
    struct in6_addr *segments,
    int num_segments,
    uint8_t *payload,
    int payload_len,
    char *command,
    int oflag
);

#endif /* SRV6_OAM_H */