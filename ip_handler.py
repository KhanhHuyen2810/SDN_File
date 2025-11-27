"""
IP Packet Handler Module for POX
Handle IP routing between subnets
"""

from pox.lib.packet import ethernet, ipv4, icmp, tcp, udp
from pox.lib.addresses import IPAddr, EthAddr
import pox.openflow.libopenflow_01 as of
from pox.core import core

log = core.getLogger()


class IPHandler:
    def __init__(self, arp_handler):
        self.arp_handler = arp_handler
        self.routing_table = {}
        
    def setup_routing_table(self):
        """Setup static routing table"""
        # Routes from s1
        self.routing_table[1] = {
            '10.0.1.0/24': (None, None),
            '10.0.2.0/24': ('10.0.2.1', 1),
            '10.0.3.0/24': ('10.0.3.1', 2),
        }
        
        # Routes from s2
        self.routing_table[2] = {
            '10.0.1.0/24': ('10.0.1.1', 1),
            '10.0.2.0/24': (None, None),
            '10.0.3.0/24': ('10.0.3.1', 2),
        }
        
        # Routes from s3
        self.routing_table[3] = {
            '10.0.1.0/24': ('10.0.1.1', 2),
            '10.0.2.0/24': ('10.0.2.1', 1),
            '10.0.3.0/24': (None, None),
        }
        
        log.info("Routing table configured")
    
    def handle_ipv4(self, event, packet, router_config):
        """Handle IPv4 packet and routing"""
        dpid = event.dpid
        
        if dpid not in router_config or dpid not in self.routing_table:
            return False
        
        ip_packet = packet.find('ipv4')
        if not ip_packet:
            return False
        
        dst_ip = str(ip_packet.dstip)
        src_ip = str(ip_packet.srcip)
        
        log.info("IP: Routing packet from %s to %s at switch s%d", src_ip, dst_ip, dpid)
        
        next_hop, out_port = self._lookup_route(dpid, dst_ip)
        
        if next_hop is None and out_port is None:
            if self._is_local_subnet(dpid, dst_ip, router_config):
                log.info("IP: Same subnet, forwarding via L2")
                return False
            else:
                log.warning("IP: No route to %s", dst_ip)
                return True
        
        if next_hop is None:
            next_hop = dst_ip
        
        next_hop_mac = self.arp_handler.get_mac(next_hop)
        
        if next_hop_mac is None:
            log.info("IP: Need ARP for %s", next_hop)
            router_mac = router_config[dpid]['mac']
            router_ip = router_config[dpid]['ip']
            self.arp_handler.send_arp_request(event.connection, router_mac, 
                                            router_ip, next_hop, out_port)
            self.arp_handler.queue_packet(next_hop, dpid, event.port, event.connection, packet)
            return True
        
        router_mac = router_config[dpid]['mac']
        packet.src = EthAddr(router_mac)
        packet.dst = EthAddr(next_hop_mac)
        
        ip_packet.ttl -= 1
        if ip_packet.ttl <= 0:
            log.warning("IP: TTL expired for packet to %s", dst_ip)
            return False
        
        self._send_packet(event.connection, out_port, packet)
        
        log.info("IP: Forwarded packet to %s via %s (port %d)", 
                dst_ip, next_hop, out_port)
        return True
    
    def _is_local_subnet(self, dpid, dst_ip, router_config):
        """Check if IP belongs to local subnet"""
        if dpid not in router_config:
            return False
        
        for port, subnet in router_config[dpid]['ports'].items():
            if subnet != 'link' and self._ip_in_network(dst_ip, subnet):
                return True
        return False
    
    def _lookup_route(self, dpid, dst_ip):
        """Find route for dst_ip"""
        if dpid not in self.routing_table:
            return None, None
        
        for network, (next_hop, out_port) in self.routing_table[dpid].items():
            if self._ip_in_network(dst_ip, network):
                return next_hop, out_port
        
        return None, None
    
    def _ip_in_network(self, ip, network):
        """Check if IP belongs to network"""
        if '/' not in network:
            return ip == network
        
        network_addr, prefix = network.split('/')
        prefix = int(prefix)
        
        ip_int = self._ip_to_int(ip)
        network_int = self._ip_to_int(network_addr)
        
        mask = (0xffffffff >> (32 - prefix)) << (32 - prefix)
        
        return (ip_int & mask) == (network_int & mask)
    
    def _ip_to_int(self, ip):
        """Convert IP string to integer"""
        parts = ip.split('.')
        return (int(parts[0]) << 24) + (int(parts[1]) << 16) + \
               (int(parts[2]) << 8) + int(parts[3])
    
    def _send_packet(self, connection, port, packet):
        """Send packet"""
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=port))
        connection.send(msg)
    
    def get_routing_info(self, dpid, dst_ip):
        """Get routing info for flow installation"""
        return self._lookup_route(dpid, dst_ip)