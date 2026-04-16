#ifndef IPV6_H
#define IPV6_H

#include <stdint.h>
#include <netinet/in.h>
#include <netinet/icmp6.h>

#define PAYLOAD_SIZE 56
#define MAX_SEGMENTS 10

struct ipv6_hdr
{
    uint32_t ver_tc_fl;
    uint16_t payload_len;
    uint8_t next_header;
    uint8_t hop_limit;
    struct in6_addr src;
    struct in6_addr dst;
};

struct srh
{
    uint8_t next_header;
    uint8_t hdr_ext_len;
    uint8_t routing_type;
    uint8_t segments_left;
    uint8_t last_entry;
    uint8_t flags;
    uint16_t tag;
    struct in6_addr segments[];
};

struct udp_hdr
{
    uint16_t src_port;
    uint16_t dst_port;
    uint16_t len;
    uint16_t cksum;
};

int16_t checksum(struct in6_addr *src, struct in6_addr *final_dst,
                 uint8_t *packet, int packet_len, int next_header);

#endif /* IPV6_H */