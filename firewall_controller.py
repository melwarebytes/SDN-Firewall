# firewall_controller.py
# POX SDN Controller – Rule-based Firewall
# Place this file in ~/pox/ext/firewall_controller.py
#
# Run with:
#   cd ~/pox
#   python pox.py firewall_controller --verbose

import os
import logging

from pox.core import core
from pox.lib.util import dpid_to_str
from pox.lib.revent import *
from pox.lib.addresses import IPAddr, EthAddr
import pox.openflow.libopenflow_01 as of

import sys
sys.path.insert(0, os.path.dirname(__file__))
from firewall_rules import FIREWALL_RULES

log = core.getLogger()

# ── Log file setup ─────────────────────────────────────────────────────────────

os.makedirs(os.path.expanduser("~/sdn-firewall/logs"), exist_ok=True)

blocked_logger = logging.getLogger("blocked")
blocked_logger.setLevel(logging.INFO)
fh = logging.FileHandler(os.path.expanduser("~/sdn-firewall/logs/blocked_packets.log"))
fh.setFormatter(logging.Formatter("%(asctime)s  %(message)s", datefmt="%Y-%m-%d %H:%M:%S"))
blocked_logger.addHandler(fh)
blocked_logger.propagate = False

# ── Priority constants ────────────────────────────────────────────────────────

PRIORITY_DEFAULT  = 0
PRIORITY_LEARNING = 10
PRIORITY_ALLOW    = 100
PRIORITY_BLOCK    = 200


class FirewallController(EventMixin):
    """
    POX SDN Firewall Controller (OpenFlow 1.0).

    On switch connect:
      - Installs DROP rules for every BLOCK entry in FIREWALL_RULES
      - Installs ALLOW rules for every ALLOW entry
      - Falls back to MAC learning for everything else

    On PacketIn:
      - MAC learning for unknown destinations
      - Software re-check of block rules for logging
    """

    def __init__(self):
        self.mac_table = {}
        core.openflow.addListeners(self)
        log.info("[+] FirewallController initialized")

    # ── Switch connect ────────────────────────────────────────────────────────

    def _handle_ConnectionUp(self, event):
        dpid = dpid_to_str(event.dpid)
        log.info(f"[+] Switch connected: DPID={dpid}")
        self.mac_table[event.dpid] = {}
        self._install_firewall_rules(event.connection)

    def _install_firewall_rules(self, connection):
        for rule in FIREWALL_RULES:
            msg = of.ofp_flow_mod()
            self._apply_match(msg.match, rule)

            if rule["action"] == "block":
                msg.priority = PRIORITY_BLOCK
                # No actions = DROP
                log.info(f"[BLOCK] Rule {rule['rule_id']} installed: {rule.get('description','')}")

            elif rule["action"] == "allow":
                msg.priority = PRIORITY_ALLOW
                msg.actions.append(of.ofp_action_output(port=of.OFPP_NORMAL))
                log.info(f"[ALLOW] Rule {rule['rule_id']} installed: {rule.get('description','')}")

            connection.send(msg)

    def _apply_match(self, match, rule):
        """Fills an ofp_match from a rule dict."""
        if "src_mac" in rule:
            match.dl_src = EthAddr(rule["src_mac"])
        if "dst_mac" in rule:
            match.dl_dst = EthAddr(rule["dst_mac"])
        if "dl_type" in rule:
            match.dl_type = rule["dl_type"]
        if "src_ip" in rule:
            match.nw_src = IPAddr(rule["src_ip"])
        if "dst_ip" in rule:
            match.nw_dst = IPAddr(rule["dst_ip"])
        if "nw_proto" in rule:
            match.nw_proto = rule["nw_proto"]
        if "tp_src" in rule:
            match.tp_src = rule["tp_src"]
        if "tp_dst" in rule:
            match.tp_dst = rule["tp_dst"]

    # ── Packet-in ─────────────────────────────────────────────────────────────

    def _handle_PacketIn(self, event):
        pkt     = event.parsed
        dpid    = event.dpid
        in_port = event.port

        if not pkt.parsed:
            return

        # MAC learning
        self.mac_table.setdefault(dpid, {})
        self.mac_table[dpid][pkt.src] = in_port

        # Software block check (for logging only — switch drops via flow rule)
        if self._check_and_log_block(pkt):
            return

        # Forwarding
        if pkt.dst in self.mac_table[dpid]:
            out_port = self.mac_table[dpid][pkt.dst]
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(pkt, in_port)
            msg.priority = PRIORITY_LEARNING
            msg.idle_timeout = 30
            msg.actions.append(of.ofp_action_output(port=out_port))
            msg.data = event.ofp
            event.connection.send(msg)
        else:
            msg = of.ofp_packet_out()
            msg.data = event.ofp
            msg.actions.append(of.ofp_action_output(port=of.OFPP_FLOOD))
            event.connection.send(msg)

    # ── Block check & logging ─────────────────────────────────────────────────

    def _check_and_log_block(self, pkt):
        ip_pkt  = pkt.find("ipv4")
        tcp_pkt = pkt.find("tcp")
        udp_pkt = pkt.find("udp")

        for rule in FIREWALL_RULES:
            if rule["action"] != "block":
                continue

            matched = True

            if "src_mac" in rule and pkt.src != EthAddr(rule["src_mac"]):
                matched = False
            if "dst_mac" in rule and pkt.dst != EthAddr(rule["dst_mac"]):
                matched = False
            if "src_ip" in rule:
                if not ip_pkt or ip_pkt.srcip != IPAddr(rule["src_ip"]):
                    matched = False
            if "dst_ip" in rule:
                if not ip_pkt or ip_pkt.dstip != IPAddr(rule["dst_ip"]):
                    matched = False
            if "nw_proto" in rule:
                if not ip_pkt or ip_pkt.protocol != rule["nw_proto"]:
                    matched = False
            if "tp_dst" in rule:
                port_matched = False
                if tcp_pkt and tcp_pkt.dstport == rule["tp_dst"]:
                    port_matched = True
                if udp_pkt and udp_pkt.dstport == rule["tp_dst"]:
                    port_matched = True
                if not port_matched:
                    matched = False

            if matched:
                src_ip = str(ip_pkt.srcip) if ip_pkt else "N/A"
                dst_ip = str(ip_pkt.dstip) if ip_pkt else "N/A"
                proto  = ip_pkt.protocol   if ip_pkt else "N/A"
                tp_dst = (tcp_pkt.dstport if tcp_pkt else
                          udp_pkt.dstport if udp_pkt else "N/A")

                entry = (
                    f"BLOCKED | Rule={rule['rule_id']} | "
                    f"SrcMAC={pkt.src} DstMAC={pkt.dst} | "
                    f"SrcIP={src_ip} DstIP={dst_ip} | "
                    f"Proto={proto} DstPort={tp_dst} | "
                    f"Desc: {rule.get('description','')}"
                )
                blocked_logger.info(entry)
                log.info(f"  ↳ {entry}")
                return True

        return False


def launch():
    core.registerNew(FirewallController)
