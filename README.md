## Sử dụng chương trình ping/traceroute

### Xây dựng chương trình

```bash
cd algo/build
make ..
```
### Chạy chương trình

```bash
sudo ./oam ping -src <source> -dst <destination> via <segment-list>
sudo ./oam trace -src <source> -dst <destination> via <segment-list>
```

## Xây dựng topology

```bash
sudo python3 mytopo.py
```

## Sử dụng eBPF

### Biên dịch file c thành file object

```bash
clang -O2 -target bpf -I/usr/include -I/usr/include/x86_64-linux-gnu -c o_flag.c -o o_flag.o
```

### Gán tc vào interface

```bash
mount -t bpf bpffs /sys/fs/bpf
tc qdisc add dev r3-eth0 ingress
tc filter add dev r3-eth0 ingress bpf da obj o_flag.o sec tc
```
