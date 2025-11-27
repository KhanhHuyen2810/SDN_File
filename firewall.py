"""
Firewall Module for POX
Layer 4 access control (TCP/UDP port filtering)
"""

import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import IPAddr
from pox.core import core

log = core.getLogger()


class Firewall:
    def __init__(self):
        self.rules = [
            ("INBOUND", "TCP", 22, "DENY"),
            ("INBOUND", "TCP", 23, "DENY"),
            ("INBOUND", "TCP", 80, "DENY"),
            ("OUTBOUND", "UDP", 53, "ALLOW"),
            ("OUTBOUND", "TCP", 443, "ALLOW"),
        ]
        
        self.PRIORITY_DENY = 100
        self.PRIORITY_ALLOW = 50
        self.PRIORITY_DEFAULT = 10
        
    def install_firewall_rules(self, connection, dpid, router_config):
        """Install firewall rules on switch"""
        if dpid not in router_config:
            return
        
        log.info("Installing firewall rules on switch s%d", dpid)
        
        host_ports = []
        for port, subnet in router_config[dpid]['ports'].items():
            if subnet != 'link':
                host_ports.append(port)
        
        log.info("Host ports for s%d: %s", dpid, host_ports)
        
        for direction, protocol, port, action in self.rules:
            if protocol == "TCP":
                proto_num = 6
            elif protocol == "UDP":
                proto_num = 17
            elif protocol == "ICMP":
                proto_num = 1
            else:
                continue
            
            msg = of.ofp_flow_mod()
            
            if action == "DENY":
                msg.priority = self.PRIORITY_DENY
            else:
                msg.priority = self.PRIORITY_ALLOW
                msg.actions.append(of.ofp_action_output(port=of.OFPP_NORMAL))
            
            msg.match.dl_type = 0x0800
            msg.match.nw_proto = proto_num
            
            for host_port in host_ports:
                msg_copy = of.ofp_flow_mod()
                msg_copy.priority = msg.priority
                msg_copy.actions = list(msg.actions)
                msg_copy.match = msg.match.clone()
                
                if direction == "INBOUND":
                    msg_copy.match.in_port = host_port
                    if port and protocol in ["TCP", "UDP"]:
                        msg_copy.match.tp_dst = port
                elif direction == "OUTBOUND":
                    if port and protocol in ["TCP", "UDP"]:
                        msg_copy.match.tp_dst = port
                
                connection.send(msg_copy)
                
                log.info("FW: %s %s port %s on s%d - %s", 
                        direction, protocol, port, dpid, action)
    
    def check_packet(self, packet, in_port, direction):
        """Check if packet is blocked"""
        ip_packet = packet.find('ipv4')
        if not ip_packet:
            return True
        
        tcp_packet = packet.find('tcp')
        udp_packet = packet.find('udp')
        icmp_packet = packet.find('icmp')
        
        if tcp_packet:
            protocol = "TCP"
            dst_port = tcp_packet.dstport
        elif udp_packet:
            protocol = "UDP"
            dst_port = udp_packet.dstport
        elif icmp_packet:
            protocol = "ICMP"
            dst_port = None
        else:
            return True
        
        for rule_dir, rule_proto, rule_port, action in self.rules:
            if rule_dir != direction:
                continue
            if rule_proto != protocol:
                continue
            
            if rule_port is not None and dst_port != rule_port:
                continue
            
            if action == "DENY":
                log.info("FW: Blocked %s %s port %s (%s)", 
                        direction, protocol, rule_port, action)
                return False
            else:
                return True
        
        return True
    
    def add_rule(self, direction, protocol, port, action):
        """Add new rule"""
        self.rules.append((direction, protocol, port, action))
        log.info("FW: Added rule - %s %s port %s: %s", 
                direction, protocol, port, action)
    
    def remove_rule(self, direction, protocol, port):
        """Remove rule"""
        self.rules = [r for r in self.rules 
                     if not (r[0] == direction and r[1] == protocol and r[2] == port)]
        log.info("FW: Removed rule - %s %s port %s", direction, protocol, port)
    
    def list_rules(self):
        """List all rules"""
        return self.rules
    
    def clear_rules(self, connection):
        """Clear all firewall flows on switch"""
        msg = of.ofp_flow_mod(command=of.OFPFC_DELETE)
        connection.send(msg)
        log.info("FW: Cleared all firewall rules")