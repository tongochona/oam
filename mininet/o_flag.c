#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <linux/if_ether.h>
#include <linux/ipv6.h>
#include <linux/pkt_cls.h>

#define O_BIT 0x20

struct ipv6_sr_hdr {
    __u8 nexthdr;
    __u8 hdrlen;
    __u8 type;
    __u8 segments_left;
    __u8 first_segment;
    __u8 flags;
    __u16 tag;
};

SEC("tc")
int srv6_oam(struct __sk_buff *skb) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;

    struct ethhdr *eth = data;
    if ((void*)(eth + 1) > data_end)
        return TC_ACT_OK;

    if (eth->h_proto != __constant_htons(ETH_P_IPV6))
        return TC_ACT_OK;

    struct ipv6hdr *ip6 = (void*)(eth + 1);
    if ((void*)(ip6 + 1) > data_end)
        return TC_ACT_OK;

    // Check Routing Header (SRH)
    if (ip6->nexthdr != 43)
        return TC_ACT_OK;

    struct ipv6_sr_hdr *srh = (void*)(ip6 + 1);
    if ((void*)(srh + 1) > data_end)
        return TC_ACT_OK;

    // 🔥 CHECK O-BIT
    if (srh->flags & O_BIT) {
        // clone packet (ví dụ gửi ra interface khác)
        bpf_clone_redirect(skb, 3, 0);
    }

    return TC_ACT_OK;
}

char _license[] SEC("license") = "GPL";