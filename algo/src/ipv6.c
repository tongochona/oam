#include "ipv6.h"
#include <string.h>
#include <stdlib.h>

int16_t checksum(struct in6_addr *src, struct in6_addr *dst,
                       uint8_t *packet, int packet_len, int next_header) {
    struct {
        struct in6_addr src;
        struct in6_addr dst;
        uint32_t plen;
        uint8_t zero[3];
        uint8_t next_header;
    } pseudo;

    memset(&pseudo, 0, sizeof(pseudo));
    pseudo.src = *src;
    pseudo.dst = *dst;          
    pseudo.plen = htonl(packet_len);
    pseudo.next_header = next_header;

    int total_len = sizeof(pseudo) + packet_len;
    uint8_t *buf = malloc(total_len);

    memcpy(buf, &pseudo, sizeof(pseudo));
    memcpy(buf + sizeof(pseudo), packet, packet_len);

    uint32_t sum = 0;
    uint16_t word;
    for (int i = 0; i < total_len - 1; i += 2) {
        memcpy(&word, buf + i, 2);
        sum += ntohs(word);
    }
    if (total_len % 2)
        sum += buf[total_len - 1] << 8;
    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    free(buf);
    return ~sum;
}
