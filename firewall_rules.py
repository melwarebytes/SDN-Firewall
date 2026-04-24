# firewall_rules.py
# Define all firewall rules here.
# Each rule is a dictionary with optional fields: src_ip, dst_ip, src_mac, dst_mac,
# dl_type (EtherType), nw_proto (IP protocol), tp_src (src port), tp_dst (dst port)
# action: "block" or "allow"

FIREWALL_RULES = [
    # ── BLOCK RULES ────────────────────────────────────────────────────────────

    # Rule 1: Block all TCP traffic from h1 (10.0.0.1) to h3 (10.0.0.3)
    {
        "rule_id": 1,
        "src_ip":  "10.0.0.1",
        "dst_ip":  "10.0.0.3",
        "dl_type": 0x0800,      # IPv4
        "nw_proto": 6,          # TCP
        "action":  "block",
        "description": "Block TCP from h1 to h3"
    },

    # Rule 2: Block UDP traffic to port 5001 (iperf) from h2 to h3
    {
        "rule_id": 2,
        "src_ip":  "10.0.0.2",
        "dst_ip":  "10.0.0.3",
        "dl_type": 0x0800,
        "nw_proto": 17,         # UDP
        "tp_dst":  5001,        # iperf default port
        "action":  "block",
        "description": "Block UDP iperf from h2 to h3 on port 5001"
    },

    # Rule 3: Block by MAC address (h1's MAC blocked from reaching h2)
    # Replace with actual MAC shown in Mininet: h1 ifconfig
    {
        "rule_id": 3,
        "src_mac": "00:00:00:00:00:01",  # h1 MAC (Mininet default)
        "dst_mac": "00:00:00:00:00:02",  # h2 MAC
        "action":  "block",
        "description": "Block traffic from h1 MAC to h2 MAC"
    },

    # ── ALLOW RULES (installed with higher priority to override blocks) ─────────

    # Rule 4: Explicitly allow ICMP (ping) from h2 to h1
    {
        "rule_id": 4,
        "src_ip":  "10.0.0.2",
        "dst_ip":  "10.0.0.1",
        "dl_type": 0x0800,
        "nw_proto": 1,          # ICMP
        "action":  "allow",
        "description": "Allow ICMP from h2 to h1"
    },

    # Rule 5: Allow all traffic from h2 to h1 on TCP port 80
    {
        "rule_id": 5,
        "src_ip":  "10.0.0.2",
        "dst_ip":  "10.0.0.1",
        "dl_type": 0x0800,
        "nw_proto": 6,
        "tp_dst":  80,
        "action":  "allow",
        "description": "Allow HTTP (TCP 80) from h2 to h1"
    },
]
