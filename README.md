# Cisco ACL Simulator — CCNA Study Tool

A Python simulator for Cisco IOS-style IPv4 Access Control Lists (ACLs). Helps understand permit/deny logic, wildcard masks, and packet filtering.

## Features

- Create standard and extended ACLs
- Add permit/deny rules with protocol, source, destination, and port matching
- Test packets against ACL rules — see which rule matches (or implicit deny)
- Hit counter per rule (like `show ip access-lists` in Cisco IOS)
- Wildcard mask matching logic (used in Cisco ACLs and OSPF)
- Preloaded demo ACL with realistic rules

## Tech Stack

- Python 3
- `ipaddress` module (standard library)

## How to Run

```bash
python acl_simulator.py
```

## CCNA Topics Covered

- Standard vs Extended ACLs
- Permit and deny statements
- Wildcard masks (inverse of subnet mask)
- Protocol filtering (TCP, UDP, ICMP, IP)
- Port-based filtering (e.g., permit tcp any any eq 80)
- Implicit deny at the end of every ACL
- Hit counters (`show ip access-lists`)
- Applying ACLs to interfaces (inbound/outbound concept)

## Wildcard Mask Reference

| Subnet Mask      | Wildcard Mask   |
|------------------|-----------------|
| 255.255.255.255  | 0.0.0.0 (host)  |
| 255.255.255.0    | 0.0.0.255       |
| 255.255.0.0      | 0.0.255.255     |
| 255.0.0.0        | 0.255.255.255   |
| 0.0.0.0          | 255.255.255.255 (any) |

## What I Learned

- Cisco ACL logic and rule evaluation order
- Wildcard mask bitwise matching
- Object-oriented Python design
- Network security filtering concepts
