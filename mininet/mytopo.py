
from mininet.log import lg
from ipmininet.iptopo import IPTopo
from ipmininet.ipnet import IPNet
from ipmininet.cli import IPCLI
from ipmininet.srv6 import enable_srv6

from mininet.term import makeTerm

from ipmininet.srv6 import SRv6EndFunction, LocalSIDTable, SRv6EndXFunction

#                                                            controller      
#                                                                |
#                                                                |
#                                                              eth3
#                                                                |
#  h1-eth0--------eth1-r1-eth0--------eth0-r2-eth1---------eth0-r3-eth2------------------eth0-r5
#                                                                |                         | 
#                                                               eth1------eth0-r4-eth1----eth1

class MyTopology(IPTopo):

    def build(self, *args, **kwargs):
        h1 = self.addHost("h1")
        controller = self.addHost("controller")
        r1 = self.addRouter("r1", lo_addresses=["2042:cafe:0:1::/64"], use_v6=True)
        r2 = self.addRouter("r2", lo_addresses=["2042:cafe:0:2::/64"], use_v6=True)
        r3 = self.addRouter("r3", lo_addresses=["2042:cafe:0:3::/64"], use_v6=True)
        r4 = self.addRouter("r4", lo_addresses=["2042:cafe:0:4::/64"], use_v6=True)
        r5 = self.addRouter("r5", lo_addresses=["2042:cafe:0:5::/64"], use_v6=True)

        lr1r2 = self.addLink(r1, r2, port1=0, port2=0)
        lr2r3 = self.addLink(r2, r3, port1=1, port2=0)
        lr3r4 = self.addLink(r3, r4, port1=1, port2=0)
        lr1h1 = self.addLink(r1, h1, port1=1, port2=0)
        lr3r5 = self.addLink(r3, r5, port1=2, port2=0)
        lr4r5 = self.addLink(r4, r5, port1=1, port2=1)
        lr3ctrl = self.addLink(r3, controller, port1=3, port2=0)

        lr1r2[r1].addParams(ip=("2001:db8:1:2::1/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr1r2[r2].addParams(ip=("2001:db8:1:2::2/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr2r3[r2].addParams(ip=("2001:db8:2:3::2/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr2r3[r3].addParams(ip=("2001:db8:2:3::3/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr3r4[r3].addParams(ip=("2001:db8:3:4::3/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr3r4[r4].addParams(ip=("2001:db8:3:4::4/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr3r5[r3].addParams(ip=("2001:db8:3:5::3/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr3r5[r5].addParams(ip=("2001:db8:3:5::5/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr4r5[r4].addParams(ip=("2001:db8:4:5::4/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr4r5[r5].addParams(ip=("2001:db8:4:5::5/64"), ospf6_hello_int=10, ospf6_dead_int=40)
        lr1h1[r1].addParams(ip=("2001:db8:1:1::1/64"), igp_passive=True)
        lr1h1[h1].addParams(ip=("2001:db8:1:1::100/64"))


        super().build(*args, **kwargs)

    def post_build(self, net):
        sid_table_r1 = LocalSIDTable(net["r1"], matching=["2042:cafe:0:1::/64"])
        sid_table_r3 = LocalSIDTable(net["r3"], matching=["2042:cafe:0:3::/64"])
        sid_table_r4 = LocalSIDTable(net["r4"], matching=["2042:cafe:0:4::/64"])
        sid_table_r5 = LocalSIDTable(net["r5"], matching=["2042:cafe:0:5::/64"])

        SRv6EndFunction(net=net, node="r1", to="2042:cafe:0:1::", table=sid_table_r1)
        SRv6EndFunction(net=net, node="r3", to="2042:cafe:0:3::", table=sid_table_r3)
        # SRv6EndXFunction(net=net, node="r3", to="2042:cafe:0:3:e000::", table=sid_table_r3, nexthop="r3-eth1")
        # SRv6EndXFunction(net=net, node="r3", to="2042:cafe:0:3:e001::", table=sid_table_r3, nexthop="r3-eth2")
        SRv6EndFunction(net=net, node="r4", to="2042:cafe:0:4::", table=sid_table_r4)
        SRv6EndFunction(net=net, node="r5", to="2042:cafe:0:5::", table=sid_table_r5)
        for n in net.hosts + net.routers:
            enable_srv6(n)

        super().post_build(net)


lg.setLogLevel("info")
net = IPNet(topo=MyTopology(), use_v4=False, allocate_IPs=False)
try:
    net.start()
    net["h1"].cmd("ip -6 route add ::0/0 via 2001:db8:1:1::1")
    # makeTerm(net["h1"], cmd="xterm -geometry 60x20 -fa 'Monospace' -fs 12")
    # net.pingAll()

    # sid_table_r1 = LocalSIDTable(net["r1"], matching=["2042:cafe:0:1::/64"])
    sid_table_r3 = LocalSIDTable(net["r3"], matching=["2042:cafe:0:3::/64"])
    # sid_table_r4 = LocalSIDTable(net["r4"], matching=["2042:cafe:0:4::/64"])
    # sid_table_r5 = LocalSIDTable(net["r5"], matching=["2042:cafe:0:5::/64"])

    # SRv6EndFunction(net=net, node="r1", to="2042:cafe:0:1::", table=sid_table_r1)
    # SRv6EndFunction(net=net, node="r3", to="2042:cafe:0:3::", table=sid_table_r3)
    SRv6EndXFunction(net=net, node="r3", to="2042:cafe:0:3:e000::", table=sid_table_r3, nexthop="2001:db8:3:4::4")
    SRv6EndXFunction(net=net, node="r3", to="2042:cafe:0:3:e001::", table=sid_table_r3, nexthop="2001:db8:3:5::5")
    # SRv6EndFunction(net=net, node="r4", to="2042:cafe:0:4::", table=sid_table_r4)
    # SRv6EndFunction(net=net, node="r5", to="2042:cafe:0:5::", table=sid_table_r5)

    IPCLI(net)
finally:
    net.stop()