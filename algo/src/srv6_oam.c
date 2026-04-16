#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <netinet/icmp6.h>
#include <errno.h>

#include "srv6_oam.h"
#include "ipv6.h"
#include "utils.h"

#define PACKET_SIZE 1500
#define PAYLOAD_SIZE 56
#define PING_COUNT 5
#define TIMEOUT_SEC 2
#define MAX_SEGMENTS 10
#define MAX_HOPS 30
#define TRACERT_PORT 33434
#define NPROBES 3

int srv6_ping(char *src_ip, char *dst_ip, char *segment_list[], int num_segments, int num_pings, bool oflag)
{

    if (num_pings <= 0)
        num_pings = PING_COUNT;

    int send_sock, recv_sock;
    struct sockaddr_in6 dest_addr;

    struct timeval start, end;

    int sent = 0, received = 0;
    double min_rtt = 1e9, max_rtt = 0, total_rtt = 0;

    // 1. Tạo socket
    send_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    if (send_sock < 0)
    {
        perror("send socket");
        return 1;
    }

    recv_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (recv_sock < 0)
    {
        perror("recv socket");
        return 1;
    }

    // 2. Set timeout
    struct timeval timeout;
    timeout.tv_sec = TIMEOUT_SEC;
    timeout.tv_usec = 0;
    setsockopt(recv_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    // Bật nhận hop limit (TTL)
    int on = 1;
    if (setsockopt(recv_sock, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &on, sizeof(on)) < 0)
    {
        perror("setsockopt IPV6_RECVHOPLIMIT");
        return 1;
    }

    // 3. Địa chỉ đích
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin6_family = AF_INET6;
    if (inet_pton(AF_INET6, segment_list[num_segments - 1], &dest_addr.sin6_addr) != 1)
    {
        printf("Invalid IPv6 address\n");
        return 1;
    }

    // create packet layout
    struct in6_addr src_addr, dst_addr;
    inet_pton(AF_INET6, src_ip, &src_addr);
    inet_pton(AF_INET6, dst_ip, &dst_addr);

    struct in6_addr segments[MAX_SEGMENTS];
    for (int i = 0; i < num_segments; i++)
    {
        inet_pton(AF_INET6, segment_list[i], &segments[i]);
    }

    int packet_len;

    uint8_t payload[PAYLOAD_SIZE];
    memset(payload, 0x61, PAYLOAD_SIZE);

    uint8_t *packet = build_srv6_packet(&packet_len, &src_addr, &dst_addr, segments, num_segments, payload, PAYLOAD_SIZE, "ping", oflag);

    uint8_t *ptr = packet;
    ptr += sizeof(struct ipv6_hdr);

    struct srh *srh = (struct srh *)ptr;
    ptr += sizeof(struct srh) + num_segments * sizeof(struct in6_addr);

    struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)ptr;

    printf("PING %s %d data bytes ", dst_ip, PAYLOAD_SIZE);

    printf("via segment-list ");
    for (int i = 1; i < num_segments; i++)
    {
        char seg_str[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &srh->segments[i], seg_str, sizeof(seg_str));
        printf("%s ", seg_str);
    }
    printf("\n");

    for (int seq = 1; seq <= num_pings; seq++)
    {
        icmp6->icmp6_cksum = 0;
        icmp6->icmp6_seq = htons(seq);

        int icmp_len = sizeof(struct icmp6_hdr) + PAYLOAD_SIZE;
        uint8_t *icmp_ptr = (uint8_t *)icmp6;
        icmp6->icmp6_cksum = htons(checksum(&src_addr, &srh->segments[0], icmp_ptr, icmp_len, IPPROTO_ICMPV6));

        gettimeofday(&start, NULL);

        if (sendto(send_sock, packet, packet_len, 0,
                   (struct sockaddr *)&dest_addr, sizeof(dest_addr)) < 0)
        {
            perror("sendto");
            continue;
        }

        sent++;

        // Sử dụng recvmsg để lấy hop limit
        char recvbuf[PACKET_SIZE];
        struct msghdr msg;
        struct iovec iov;
        char cmsgbuf[128];
        int hop_limit = -1;

        struct sockaddr_in6 src_addr_reply;

        memset(&msg, 0, sizeof(msg));
        memset(cmsgbuf, 0, sizeof(cmsgbuf));
        iov.iov_base = recvbuf;
        iov.iov_len = sizeof(recvbuf);
        msg.msg_name = &src_addr_reply;
        msg.msg_namelen = sizeof(src_addr_reply);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsgbuf;
        msg.msg_controllen = sizeof(cmsgbuf);

        int n = recvmsg(recv_sock, &msg, 0);

        struct icmp6_hdr *reply = (struct icmp6_hdr *)recvbuf;

        gettimeofday(&end, NULL);

        // Lấy hop limit từ control message
        struct cmsghdr *cmsg;
        for (cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg))
        {
            if (cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_HOPLIMIT)
            {
                hop_limit = *(int *)CMSG_DATA(cmsg);
                break;
            }
        }

        char src_addr_str_reply[INET6_ADDRSTRLEN];
        inet_ntop(AF_INET6, &src_addr_reply.sin6_addr, src_addr_str_reply, sizeof(src_addr_str_reply));

        while (1)
        {
            if (n < 0)
            {
                if (errno == EAGAIN || errno == EWOULDBLOCK)
                {
                    printf("Request timeout for icmp_seq %d\n", seq);
                    break;
                }
                else
                {
                    perror("recvmsg");
                }
                continue;
            }
            if (n < (int)(sizeof(struct icmp6_hdr) + PAYLOAD_SIZE))
            {
                n = recvmsg(recv_sock, &msg, 0);
                gettimeofday(&end, NULL);
                continue;
            }
            else if (strcmp(src_addr_str_reply, segment_list[0]) == 0)
            {
                if (reply->icmp6_id == (getpid() & 0xFFFF) &&
                    reply->icmp6_seq == htons(seq) &&
                    reply->icmp6_type == ICMP6_ECHO_REPLY)
                {
                    double rtt = time_diff(&start, &end);

                    printf("Reply from %s: icmp_seq=%d ttl=%d time=%.2f ms\n",
                           src_addr_str_reply, ntohs(reply->icmp6_seq), hop_limit, rtt);

                    received++;
                    total_rtt += rtt;

                    if (rtt < min_rtt)
                        min_rtt = rtt;
                    if (rtt > max_rtt)
                        max_rtt = rtt;
                    break;
                }
                else
                {
                    n = recvmsg(recv_sock, &msg, 0);
                    gettimeofday(&end, NULL);
                    continue;
                }
            }
            // else if (reply->icmp6_id == (getpid() & 0xFFFF) &&
            //          reply->icmp6_seq == htons(seq))
            // {
            //     if (reply->icmp6_type == ICMP6_TIME_EXCEEDED)
            //     {
            //         printf(".\n");
            //         break;
            //     }
            //     else if (reply->icmp6_type == ICMP6_DST_UNREACH)
            //     {
            //         printf("U\n");
            //         break;
            //     }
            //     else if (reply->icmp6_type == ICMP6_PACKET_TOO_BIG)
            //     {
            //         printf("P\n");
            //         break;
            //     }
            //     else
            //     {
            //         printf("?\n");
            //         n = recvmsg(recv_sock, &msg, 0);
            //         gettimeofday(&end, NULL);
            //     }
            // }
            else
            {
                n = recvmsg(recv_sock, &msg, 0);
                gettimeofday(&end, NULL);
            }
        }
        // Thêm delay 1 giây giữa các gói ping
        if (seq < num_pings)
            sleep(1);
    }

    // Thống kê
    printf("\n--- %s ping statistics ---\n", dst_ip);
    printf("%d packets transmitted, %d received, %.0f%% packet loss\n",
           sent, received,
           (sent - received) * 100.0 / sent);

    if (received > 0)
    {
        printf("rtt min/avg/max = %.2f/%.2f/%.2f ms\n",
               min_rtt, total_rtt / received, max_rtt);
    }

    free(packet);
    close(send_sock);
    close(recv_sock);
    return 0;
}

int srv6_traceroute(char *src_ip, char *dst_ip, char *segment_list[], int num_segments, bool oflag)
{

    int send_sock, recv_sock;
    struct sockaddr_in6 dest_addr;

    struct timeval start, end;

    int sent = 0, received = 0;
    double min_rtt = 1e9, max_rtt = 0, total_rtt = 0;

    // 1. Tạo socket
    send_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_RAW);
    if (send_sock < 0)
    {
        perror("send socket");
        return 1;
    }
    recv_sock = socket(AF_INET6, SOCK_RAW, IPPROTO_ICMPV6);
    if (recv_sock < 0)
    {
        perror("recv socket");
        return 1;
    }

    // 2. Set timeout
    struct timeval timeout;
    timeout.tv_sec = TIMEOUT_SEC;
    timeout.tv_usec = 0;
    setsockopt(recv_sock, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));

    // 3. Địa chỉ đích
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin6_family = AF_INET6;
    if (inet_pton(AF_INET6, segment_list[num_segments - 1], &dest_addr.sin6_addr) != 1)
    {
        printf("Invalid IPv6 address\n");
        return 1;
    }

    // create packet layout

    struct in6_addr src_addr, dst_addr;
    inet_pton(AF_INET6, src_ip, &src_addr);
    inet_pton(AF_INET6, dst_ip, &dst_addr);

    struct in6_addr segments[MAX_SEGMENTS];
    for (int i = 0; i < num_segments; i++)
    {
        inet_pton(AF_INET6, segment_list[i], &segments[i]);
    }

    int packet_len;

    uint8_t payload[PAYLOAD_SIZE];
    memset(payload, 0x61, PAYLOAD_SIZE);

    uint8_t *packet = build_srv6_packet(&packet_len, &src_addr, &dst_addr, segments, num_segments, payload, PAYLOAD_SIZE, "trace", oflag);

    uint8_t *ptr = packet;
    struct ipv6_hdr *ip6 = (struct ipv6_hdr *)ptr;
    ptr += sizeof(struct ipv6_hdr);

    struct srh *srh = (struct srh *)ptr;
    ptr += sizeof(struct srh) + num_segments * sizeof(struct in6_addr);

    struct udp_hdr *udp = (struct udp_hdr *)ptr;

    printf("Traceroute to %s", dst_ip);
    if (num_segments > 0)
    {
        printf(" via segment-list ");
        for (int i = 1; i < num_segments; i++)
        {
            char seg_str[INET6_ADDRSTRLEN];
            inet_ntop(AF_INET6, &srh->segments[i], seg_str, sizeof(seg_str));
            printf("%s ", seg_str);
        }
    }
    printf("\n");

    for (int hop = 1; hop <= MAX_HOPS; hop++)
    {
        int got_reply = 0;
        int reached_dst = 0;

        printf("%2d", hop);
        fflush(stdout);

        /* Send NPROBES probes for this hop */
        for (int probe = 0; probe < NPROBES; probe++)
        {
            ip6->hop_limit = (uint8_t)hop;

            udp->src_port = htons((uint16_t)(TRACERT_PORT + hop));
            udp->dst_port = htons((uint16_t)(TRACERT_PORT + hop + probe));

            udp->cksum = 0;
            udp->cksum = htons(checksum(&ip6->src, &srh->segments[0],
                                        (uint8_t *)udp,
                                        (int)sizeof(struct udp_hdr) + PAYLOAD_SIZE, IPPROTO_UDP));

            struct timeval t_send, t_recv;
            gettimeofday(&t_send, NULL);

            if (sendto(send_sock, packet, packet_len, 0,
                       (struct sockaddr *)&dest_addr, sizeof(dest_addr)) < 0)
            {
                perror("sendto");
                printf("  *");
                fflush(stdout);
                continue;
            }

            /* ── receive reply ── */
            char recvbuf[PACKET_SIZE];
            struct msghdr msg;
            struct iovec iov;
            char cmsgbuf[256];
            struct sockaddr_in6 src_addr_reply;

            memset(&msg, 0, sizeof(msg));
            memset(cmsgbuf, 0, sizeof(cmsgbuf));
            iov.iov_base = recvbuf;
            iov.iov_len = sizeof(recvbuf);
            msg.msg_iov = &iov;
            msg.msg_iovlen = 1;
            msg.msg_name = &src_addr_reply;
            msg.msg_namelen = sizeof(src_addr_reply);
            msg.msg_control = cmsgbuf;
            msg.msg_controllen = sizeof(cmsgbuf);

            int n = recvmsg(recv_sock, &msg, 0);
            gettimeofday(&t_recv, NULL);

            struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)recvbuf;
            struct ipv6_hdr *inner_ip6 = (struct ipv6_hdr *)(recvbuf + sizeof(struct icmp6_hdr));
            struct srh *inner_srh;
            struct udp_hdr *inner_udp;

            while (1)
            {
                if (n < 0)
                {
                    if (errno == EAGAIN || errno == EWOULDBLOCK)
                        printf("  *");
                    else
                        perror("\nrecvmsg");
                    fflush(stdout);
                    break;
                }
                if (n < (int)(sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr)))
                {
                    n = recvmsg(recv_sock, &msg, 0);
                    gettimeofday(&t_recv, NULL);
                    continue;
                }
                if (inner_ip6->next_header == 43)
                {
                    inner_srh = (struct srh *)(recvbuf + sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr));
                    int seg_count = inner_srh->last_entry + 1;
                    /* Kiểm tra buffer đủ chứa hết segment list */
                    size_t srh_needed = sizeof(struct srh) + seg_count * sizeof(struct in6_addr);
                    if (n < (int)(sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr) + srh_needed))
                    {
                        n = recvmsg(recv_sock, &msg, 0);
                        gettimeofday(&t_recv, NULL);
                        continue;
                    }
                    else
                    {
                        inner_udp = (struct udp_hdr *)(recvbuf + sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr) + srh_needed);
                    }
                }
                else if (inner_ip6->next_header == IPPROTO_UDP)
                {
                    inner_udp = (struct udp_hdr *)(recvbuf + sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr));
                }

                if (inner_udp->src_port == htons((uint16_t)(TRACERT_PORT + hop)) &&
                    inner_udp->dst_port == htons((uint16_t)(TRACERT_PORT + hop + probe)))
                {

                    char reply_src[INET6_ADDRSTRLEN];
                    inet_ntop(AF_INET6, &src_addr_reply.sin6_addr, reply_src, sizeof(reply_src));

                    double rtt = time_diff(&t_send, &t_recv);

                    if (probe == 0)
                        printf("  %s", reply_src);

                    printf("  %.3f ms", rtt);
                    fflush(stdout);

                    if (probe == NPROBES - 1)
                    {
                        struct ipv6_hdr *inner_ip6 = (struct ipv6_hdr *)(recvbuf + sizeof(struct icmp6_hdr));
                        if (inner_ip6->next_header == 43)
                        {
                            struct srh *inner_srh = (struct srh *)(recvbuf + sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr));

                            int seg_count = inner_srh->last_entry + 1;

                            /* Kiểm tra buffer đủ chứa hết segment list */
                            size_t srh_needed = sizeof(struct srh) + seg_count * sizeof(struct in6_addr);
                            if (n >= (int)(sizeof(struct icmp6_hdr) + sizeof(struct ipv6_hdr) + srh_needed))
                            {
                                printf("\n");
                                char da_str[INET6_ADDRSTRLEN];
                                inet_ntop(AF_INET6, &inner_ip6->dst, da_str, sizeof(da_str));
                                printf(" DA: %s,\n", da_str);
                                printf(" SRH: (");
                                char seg_str[INET6_ADDRSTRLEN];
                                for (int i = 0; i < seg_count; i++)
                                {
                                    inet_ntop(AF_INET6, &inner_srh->segments[i], seg_str, sizeof(seg_str));
                                    printf("%s, ", seg_str);
                                }
                                printf(", %d)\n", inner_srh->segments_left);
                            }
                        }
                    }

                    got_reply = 1;

                    if (icmp6->icmp6_type == ICMP6_DST_UNREACH &&
                        icmp6->icmp6_code == ICMP6_DST_UNREACH_NOPORT)
                    {
                        reached_dst = 1;
                    }
                    break;
                }
                n = recvmsg(recv_sock, &msg, 0);
                gettimeofday(&t_recv, NULL);
            }
            sleep(1);
        } /* end probe loop */

        printf("\n");

        if (reached_dst)
        {
            printf("Destination reached.\n");
            break;
        }

        if (!got_reply && hop == MAX_HOPS)
        {
            printf("Max hops (%d) reached without reply.\n", MAX_HOPS);
        }
    }

    free(packet);
    close(send_sock);
    close(recv_sock);
    return 0;
}

uint8_t *build_srv6_packet(
    int *out_len,
    struct in6_addr *src,
    struct in6_addr *dst,
    struct in6_addr *segments,
    int num_segments,
    uint8_t *payload,
    int payload_len,
    char *command,
    int oflag)
{
    int ipv6_len = sizeof(struct ipv6_hdr);
    int srh_len = sizeof(struct srh) + num_segments * sizeof(struct in6_addr);
    int icmp_len = sizeof(struct icmp6_hdr) + payload_len;
    int udp_len = sizeof(struct udp_hdr) + payload_len;

    int total_len;
    if (strcmp(command, "ping") == 0)
        total_len = ipv6_len + srh_len + icmp_len;
    else if (strcmp(command, "trace") == 0)
        total_len = ipv6_len + srh_len + udp_len;
    else
        return NULL;

    uint8_t *packet = malloc(total_len);
    if (!packet)
    {
        perror("malloc");
        return NULL;
    }

    memset(packet, 0, total_len);

    // Build the packet
    uint8_t *ptr = packet;

    // IPv6 header
    struct ipv6_hdr *ip6 = (struct ipv6_hdr *)ptr;
    ip6->ver_tc_fl = htonl((6 << 28)); // Version 6
    ip6->payload_len = htons(total_len - ipv6_len);
    ip6->next_header = 43; // SRH
    ip6->hop_limit = 64;
    ip6->src = *src;
    ip6->dst = segments[num_segments - 1];
    ptr += ipv6_len;

    // SRH
    struct srh *srh = (struct srh *)ptr;
    srh->routing_type = 4; // SRH
    srh->hdr_ext_len = num_segments * sizeof(struct in6_addr) / 8;
    srh->segments_left = num_segments - 1;
    srh->last_entry = num_segments - 1;
    memcpy(srh->segments, segments, num_segments * sizeof(struct in6_addr));
    srh->flags = oflag ? (1 << 5) : 0x0;
    printf("SRH flags: 0x%02x,     %d\n", ntohl(srh->flags), srh->flags);
    srh->tag = 0;
    ptr += srh_len;

    if (strcmp(command, "ping") == 0)
    {
        // ICMPv6 Echo Request
        srh->next_header = IPPROTO_ICMPV6;
        struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)ptr;
        icmp6->icmp6_type = ICMP6_ECHO_REQUEST;
        icmp6->icmp6_code = 0;
        icmp6->icmp6_id = getpid() & 0xFFFF;
        icmp6->icmp6_seq = htons(1);
        icmp6->icmp6_cksum = 0;
        memcpy((uint8_t *)icmp6 + sizeof(struct icmp6_hdr), payload, payload_len);
    }
    else if (strcmp(command, "trace") == 0)
    {
        // UDP header for traceroute
        srh->next_header = IPPROTO_UDP;
        struct udp_hdr *udp = (struct udp_hdr *)ptr;
        udp->src_port = htons(33434);
        udp->dst_port = htons(33434);
        udp->len = htons(sizeof(struct udp_hdr) + payload_len);
        memcpy((uint8_t *)udp + sizeof(struct udp_hdr), payload, payload_len);
    }
    *out_len = total_len;
    return packet;
}
