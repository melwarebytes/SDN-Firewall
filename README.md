# SDN Controller-Based Firewall

A software-defined networking firewall implemented using POX controller and Mininet. The controller installs OpenFlow drop rules on an OVS switch to block or allow traffic between hosts based on IP address and port number, with logging of blocked packets.

---

## Problem Statement

Traditional firewalls require per-device hardware configuration. This project implements an SDN-based firewall where a central POX controller pushes flow rules to a switch dynamically. Traffic filtering is defined in one place and enforced at the switch level without touching any hardware.

---

## Topology

```
        POX Controller (127.0.0.1:6633)
                    |
    h1 ─┐
    h2 ─┼── s1 (OVS Switch)
    h3 ─┘

h1: 10.0.0.1  MAC: 00:00:00:00:00:01
h2: 10.0.0.2  MAC: 00:00:00:00:00:02
h3: 10.0.0.3  MAC: 00:00:00:00:00:03
```

---

## Firewall Rules

| Rule | Match | Action |
|------|-------|--------|
| 1 | TCP from h1 (10.0.0.1) to h3 (10.0.0.3) | DROP |
| 2 | UDP from h2 (10.0.0.2) to h3 (10.0.0.3) on port 5001 | DROP |

All other traffic is forwarded normally via MAC learning.

**Priority scheme:**
- `200` — Block rules (drop, matched first)
- `10` — MAC learning forwarding rules
- `0` — Table-miss (send to controller)

---

## Setup

### Requirements

```bash
sudo apt-get install -y mininet openvswitch-switch python3
git clone https://github.com/noxrepo/pox.git ~/pox
```

### Project Files

```bash
mkdir ~/sdn-firewall
# Place these files in ~/sdn-firewall/
# - firewall_controller.py
# - firewall_rules.py
# - topology.py

# Copy controller files into POX
cp ~/sdn-firewall/firewall_controller.py ~/pox/ext/
cp ~/sdn-firewall/firewall_rules.py      ~/pox/ext/
```

---

## Running

**Terminal 1 — Start POX controller first:**
```bash
cd ~/pox
python pox.py log.level --DEBUG firewall_controller
```

Wait for:
```
[+] Switch connected: DPID=...
[BLOCK] Rule 1 installed: Block TCP from h1 to h3
[BLOCK] Rule 2 installed: Block UDP iperf from h2 to h3 on port 5001
```

**Terminal 2 — Start Mininet:**
```bash
sudo mn -c
sudo python3 ~/sdn-firewall/topology.py
```

---

## Test Scenarios

### Scenario 1 — Baseline
```
mininet> pingall
```
All hosts can reach each other via ICMP. This confirms basic connectivity and MAC learning work before firewall-specific tests.

### Scenario 2 — Blocked: TCP from h1 to h3 (Rule 1)
```
mininet> h3 iperf -s &
mininet> h1 iperf -c 10.0.0.3 -t 5
```
Expected: `tcp connect failed: Connection timed out` — Rule 1 drops all TCP packets from h1 to h3 at the switch.

### Scenario 3 — Blocked: UDP port 5001 from h2 to h3 (Rule 2)
```
mininet> h3 iperf -s -u -p 5001 &
mininet> h2 iperf -c 10.0.0.3 -u -p 5001 -t 5
```
Expected: 0 Mbps throughput — UDP datagrams to port 5001 are dropped.

### Scenario 4 — Allowed: TCP from h2 to h3 (no rule blocks this)
```
mininet> h3 iperf -s &
mininet> h2 iperf -c 10.0.0.3 -t 5
```
Expected: ~9 Mbps throughput — h2 to h3 TCP is not blocked, proving rules are specific and not over-blocking.

---

## Verification

### Flow table (Terminal 3)
```bash
sudo ovs-ofctl dump-flows s1
```
Expected output includes:
```
priority=200,tcp,nw_src=10.0.0.1,nw_dst=10.0.0.3 actions=drop
priority=200,udp,nw_src=10.0.0.2,nw_dst=10.0.0.3,udp_dst=5001 actions=drop
```

### Blocked packet log
```bash
cat ~/sdn-firewall/logs/blocked_packets.log
```
A new entry is written every time a blocked packet reaches the controller.

---

## Expected Results

| Test | Expected |
|------|----------|
| pingall | All hosts reachable |
| h1 iperf TCP → h3 | Connection timed out |
| h2 iperf UDP 5001 → h3 | 0 Mbps |
| h2 iperf TCP → h3 | ~9 Mbps (allowed) |
| dump-flows s1 | Drop rules visible at priority 200 |
| blocked_packets.log | Entries for blocked flows |
