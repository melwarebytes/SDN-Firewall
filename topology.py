# topology.py
# Custom Mininet topology for SDN Firewall — connects to POX controller
#
# Run with:
#   sudo python3 topology.py

from mininet.net import Mininet
from mininet.node import RemoteController, OVSSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink


def build_firewall_topology():
    """
    Topology:
                     POX Controller (127.0.0.1:6633)
                              |
        h1 ─┐
        h2 ─┼── s1 (OVS)
        h3 ─┘

    Hosts:
      h1: 10.0.0.1  MAC: 00:00:00:00:00:01
      h2: 10.0.0.2  MAC: 00:00:00:00:00:02
      h3: 10.0.0.3  MAC: 00:00:00:00:00:03
    """

    setLogLevel("info")

    net = Mininet(
        controller=RemoteController,
        switch=OVSSwitch,
        link=TCLink,
        autoSetMacs=True,
    )

    info("*** Adding controller\n")
    net.addController(
        "c0",
        controller=RemoteController,
        ip="127.0.0.1",
        port=6633,
    )

    info("*** Adding switch\n")
    s1 = net.addSwitch("s1")

    info("*** Adding hosts\n")
    h1 = net.addHost("h1", ip="10.0.0.1/24")
    h2 = net.addHost("h2", ip="10.0.0.2/24")
    h3 = net.addHost("h3", ip="10.0.0.3/24")

    info("*** Adding links\n")
    net.addLink(h1, s1, bw=10, delay="5ms")
    net.addLink(h2, s1, bw=10, delay="5ms")
    net.addLink(h3, s1, bw=10, delay="5ms")

    info("*** Starting network\n")
    net.start()

    info("\n=== Topology Ready ===\n")
    info(f"  h1: {h1.IP()}  MAC: {h1.MAC()}\n")
    info(f"  h2: {h2.IP()}  MAC: {h2.MAC()}\n")
    info(f"  h3: {h3.IP()}  MAC: {h3.MAC()}\n")
    info("\nFirewall Rules Active:\n")
    info("  [BLOCK] TCP  h1 -> h3\n")
    info("  [BLOCK] UDP  h2 -> h3 port 5001\n")
    info("  [BLOCK] MAC  h1 -> h2\n")
    info("  [ALLOW] ICMP h2 -> h1\n")
    info("  [ALLOW] TCP  h2 -> h1 port 80\n")
    info("\nOpening Mininet CLI...\n")

    CLI(net)

    info("*** Stopping network\n")
    net.stop()


if __name__ == "__main__":
    build_firewall_topology()
