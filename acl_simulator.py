"""
Cisco ACL Simulator — CCNA Study Tool
Simulates standard and extended IPv4 Access Control Lists (ACLs).
Helps understand permit/deny rule matching logic used in Cisco IOS.
"""
import ipaddress

class ACLRule:
    def __init__(self, seq, action, protocol, src, src_wildcard, dst=None, dst_wildcard=None, dst_port=None, description=""):
        self.seq = seq
        self.action = action.lower()        # "permit" or "deny"
        self.protocol = protocol.lower()    # "ip", "tcp", "udp", "icmp", "any"
        self.src = src
        self.src_wildcard = src_wildcard
        self.dst = dst
        self.dst_wildcard = dst_wildcard
        self.dst_port = dst_port            # int or None
        self.description = description
        self.hit_count = 0

    def matches_address(self, ip_str, network_str, wildcard_str):
        """Check if an IP matches an address + wildcard mask."""
        if network_str.lower() == "any":
            return True
        if network_str.lower() == "host":
            return False  # handled separately
        try:
            ip = ipaddress.IPv4Address(ip_str)
            net = ipaddress.IPv4Address(network_str)
            wild = ipaddress.IPv4Address(wildcard_str)
            # Wildcard mask: 0 = must match, 1 = don't care
            net_int = int(net)
            wild_int = int(wild)
            ip_int = int(ip)
            return (ip_int & ~wild_int) == (net_int & ~wild_int)
        except ValueError:
            return False

    def matches(self, protocol, src_ip, dst_ip=None, dst_port=None):
        # Protocol check
        if self.protocol not in ("any", "ip", protocol.lower()):
            return False

        # Source check
        if self.src.lower() == "any":
            src_match = True
        elif self.src.lower() == "host":
            src_match = (src_ip == self.src_wildcard)
        else:
            src_match = self.matches_address(src_ip, self.src, self.src_wildcard or "0.0.0.0")

        if not src_match:
            return False

        # Destination check (extended ACL)
        if self.dst is not None:
            if dst_ip is None:
                return False
            if self.dst.lower() == "any":
                dst_match = True
            elif self.dst.lower() == "host":
                dst_match = (dst_ip == self.dst_wildcard)
            else:
                dst_match = self.matches_address(dst_ip, self.dst, self.dst_wildcard or "0.0.0.0")
            if not dst_match:
                return False

        # Port check
        if self.dst_port is not None and dst_port is not None:
            if self.dst_port != dst_port:
                return False

        return True

    def __str__(self):
        base = f"{self.seq:>4}  {self.action.upper():<8} {self.protocol.upper():<6} {self.src}"
        if self.src != "any":
            base += f" {self.src_wildcard}"
        if self.dst:
            base += f"  ->  {self.dst}"
            if self.dst_wildcard:
                base += f" {self.dst_wildcard}"
        if self.dst_port:
            base += f" port {self.dst_port}"
        base += f"   (hits: {self.hit_count})"
        if self.description:
            base += f"  ! {self.description}"
        return base


class ACL:
    def __init__(self, name, acl_type="extended"):
        self.name = name
        self.acl_type = acl_type  # "standard" or "extended"
        self.rules = []
        self.implicit_deny_count = 0

    def add_rule(self, action, protocol, src, src_wildcard="0.0.0.0",
                 dst=None, dst_wildcard=None, dst_port=None, description=""):
        seq = (len(self.rules) + 1) * 10
        rule = ACLRule(seq, action, protocol, src, src_wildcard, dst, dst_wildcard, dst_port, description)
        self.rules.append(rule)

    def evaluate(self, protocol, src_ip, dst_ip=None, dst_port=None):
        """Evaluate a packet against ACL rules. Returns (action, matched_rule)."""
        for rule in self.rules:
            if rule.matches(protocol, src_ip, dst_ip, dst_port):
                rule.hit_count += 1
                return rule.action, rule
        self.implicit_deny_count += 1
        return "deny", None  # Implicit deny all at end of every ACL

    def show(self):
        print(f"\n  IP Access List: {self.name} ({self.acl_type.upper()})")
        print("  " + "-" * 70)
        if not self.rules:
            print("  (no rules configured)")
        for rule in self.rules:
            print(f"  {rule}")
        print(f"  {'implicit deny any':>4}                                   (hits: {self.implicit_deny_count})")


def demo_acl():
    """Create a realistic demo ACL to illustrate CCNA concepts."""
    acl = ACL("OUTSIDE_IN", "extended")
    acl.add_rule("permit", "tcp", "any", dst="192.168.1.0", dst_wildcard="0.0.0.255", dst_port=80,  description="Allow HTTP to web server subnet")
    acl.add_rule("permit", "tcp", "any", dst="192.168.1.0", dst_wildcard="0.0.0.255", dst_port=443, description="Allow HTTPS to web server subnet")
    acl.add_rule("permit", "tcp", "10.0.0.0", "0.255.255.255", dst="any", dst_port=22, description="Allow SSH from internal")
    acl.add_rule("deny",   "tcp", "any", dst="192.168.2.0", dst_wildcard="0.0.0.255", description="Block all TCP to sensitive subnet")
    acl.add_rule("permit", "icmp", "any", dst="any", description="Allow ICMP (ping)")
    acl.add_rule("permit", "ip", "192.168.0.0", "0.0.255.255", description="Allow all from RFC1918 /16")
    return acl


def main():
    print("=" * 60)
    print("  CISCO ACL SIMULATOR — CCNA Study Tool")
    print("=" * 60)
    print("  Simulates Cisco IOS Access Control List logic")

    acls = {}

    while True:
        print("\n1. Create new ACL")
        print("2. Add rule to ACL")
        print("3. Test packet against ACL")
        print("4. Show ACL rules + hit counts")
        print("5. Load Demo ACL (OUTSIDE_IN)")
        print("6. Exit")
        choice = input("\nChoose: ").strip()

        if choice == "1":
            name = input("ACL name: ").strip()
            acl_type = input("Type (standard/extended) [extended]: ").strip() or "extended"
            acls[name] = ACL(name, acl_type)
            print(f"ACL '{name}' created.")

        elif choice == "2":
            if not acls:
                print("No ACLs. Create one first."); continue
            print("ACLs:", ", ".join(acls.keys()))
            name = input("ACL name: ").strip()
            if name not in acls:
                print("ACL not found."); continue
            acl = acls[name]
            action = input("Action (permit/deny): ").strip()
            protocol = input("Protocol (ip/tcp/udp/icmp/any): ").strip() or "ip"
            src = input("Source IP (or 'any'): ").strip() or "any"
            src_wild = "0.0.0.0"
            if src != "any":
                src_wild = input("Source wildcard [0.0.0.0]: ").strip() or "0.0.0.0"
            dst = input("Destination IP (or 'any', blank=none): ").strip() or None
            dst_wild = None
            if dst and dst != "any":
                dst_wild = input("Dest wildcard [0.0.0.0]: ").strip() or "0.0.0.0"
            dst_port = None
            if protocol in ("tcp", "udp"):
                port_str = input("Destination port (blank=any): ").strip()
                if port_str.isdigit():
                    dst_port = int(port_str)
            desc = input("Description (optional): ").strip()
            acl.add_rule(action, protocol, src, src_wild, dst, dst_wild, dst_port, desc)
            print("Rule added.")

        elif choice == "3":
            if not acls:
                print("No ACLs. Load demo or create one first."); continue
            print("ACLs:", ", ".join(acls.keys()))
            name = input("ACL name: ").strip()
            if name not in acls:
                print("ACL not found."); continue
            acl = acls[name]
            protocol = input("Packet protocol (tcp/udp/icmp/ip): ").strip() or "tcp"
            src_ip = input("Source IP: ").strip()
            dst_ip = input("Destination IP: ").strip() or None
            dst_port = None
            if protocol in ("tcp", "udp"):
                port_str = input("Destination port: ").strip()
                if port_str.isdigit():
                    dst_port = int(port_str)
            action, rule = acl.evaluate(protocol, src_ip, dst_ip, dst_port)
            result = "PERMITTED" if action == "permit" else "DENIED"
            print(f"\n  Result: {result}")
            if rule:
                print(f"  Matched rule: {rule}")
            else:
                print(f"  Matched: implicit deny (no rule matched)")

        elif choice == "4":
            if not acls:
                print("No ACLs."); continue
            for acl in acls.values():
                acl.show()

        elif choice == "5":
            acls["OUTSIDE_IN"] = demo_acl()
            print("Demo ACL 'OUTSIDE_IN' loaded.")
            acls["OUTSIDE_IN"].show()

        elif choice == "6":
            print("Goodbye!")
            break
        else:
            print("Invalid option.")

if __name__ == "__main__":
    main()
