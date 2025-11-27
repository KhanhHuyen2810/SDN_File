"""
SDN Router Controller for POX
Main controller integrating all modules
"""

from pox.core import core
import pox.openflow.libopenflow_01 as of
from pox.lib.packet import ethernet, arp, ipv4, icmp, tcp, udp
from pox.lib.addresses import IPAddr, EthAddr
from pox.lib.util import dpid_to_str

from arp_handler import ARPHandler
from ip_handler import IPHandler
from firewall import Firewall
from flow_installer import FlowInstaller
from monitor import Monitor

log = core.getLogger()


class SDNRouter:
    def __init__(self):
        self.mac_to_port = {}
        
        self.router_config = {
            1: {
                'ip': '10.0.1.1',
                'mac': '00:00:00:00:00:01',
                'ports': {1: 'link', 2: 'link', 3: '10.0.1.0/24', 4: '10.0.1.0/24'}
            },
            2: {
                'ip': '10.0.2.1',
                'mac': '00:00:00:00:00:02',
                'ports': {1: 'link', 2: 'link', 4: '10.0.2.0/24', 5: '10.0.2.0/24'}
            },
            3: {
                'ip': '10.0.3.1',
                'mac': '00:00:00:00:00:03',
                'ports': {1: 'link', 2: 'link', 3: '10.0.3.0/24', 4: '10.0.3.0/24'}
            }
        }
        
        self.arp_handler = ARPHandler()
        self.ip_handler = IPHandler(self.arp_handler)
        self.firewall = Firewall()
        self.flow_installer = FlowInstaller(self.arp_handler)
        self.monitor = Monitor()
        
        self.ip_handler.setup_routing_table()
        
        self.connections = {}
        
        core.openflow.addListeners(self)
        
        log.info("SDN Router Controller initialized")
    
    def _handle_ConnectionUp(self, event):
        """Handle switch connection"""
        dpid = event.dpid
        log.info("Switch s%d connected", dpid)
        
        self.connections[dpid] = event.connection
        
        msg = of.ofp_flow_mod()
        msg.priority = 0
        msg.actions.append(of.ofp_action_output(port=of.OFPP_CONTROLLER))
        event.connection.send(msg)
        
        self.firewall.install_firewall_rules(event.connection, dpid, 
                                            self.router_config)
        
        if len(self.connections) == 3 and self.monitor.timer is None:
            self.monitor.start(self.connections)
    
    def _handle_PacketIn(self, event):
        """Handle packet_in"""
        packet = event.parsed
        dpid = event.dpid
        inport = event.port
        
        if not packet.parsed:
            log.warning("Ignoring incomplete packet")
            return
        
        if packet.type == ethernet.LLDP_TYPE:
            return
        
        if dpid not in self.mac_to_port:
            self.mac_to_port[dpid] = {}
        self.mac_to_port[dpid][packet.src] = inport
        
        if packet.type == ethernet.ARP_TYPE:
            if self.arp_handler.handle_arp(event, self.router_config):
                return
        
        if packet.type == ethernet.IP_TYPE:
            if self._handle_ipv4_packet(event, packet):
                return
        
        self._handle_l2_switch(event, packet)
    
    def _handle_ipv4_packet(self, event, packet):
        """Handle IPv4 packet and routing"""
        dpid = event.dpid
        
        ip_packet = packet.find('ipv4')
        if not ip_packet:
            return False
        
        tcp_packet = packet.find('tcp')
        udp_packet = packet.find('udp')
        icmp_packet = packet.find('icmp')
        
        if tcp_packet:
            proto = 6
            src_port = tcp_packet.srcport
            dst_port = tcp_packet.dstport
        elif udp_packet:
            proto = 17
            src_port = udp_packet.srcport
            dst_port = udp_packet.dstport
        elif icmp_packet:
            proto = 1
            src_port = None
            dst_port = None
        else:
            proto = ip_packet.protocol
            src_port = None
            dst_port = None
        
        log.info("IPv4 packet: %s -> %s (proto=%d)", 
                ip_packet.srcip, ip_packet.dstip, proto)
        
        direction = "INBOUND"
        if dpid in self.router_config:
            for port, subnet in self.router_config[dpid]['ports'].items():
                if event.port == port and subnet != 'link':
                    direction = "INBOUND"
                    break
                elif event.port == port and subnet == 'link':
                    direction = "OUTBOUND"
                    break
        
        if not self.firewall.check_packet(packet, event.port, direction):
            log.info("Packet blocked by firewall")
            return True
        
        next_hop, out_port = self.ip_handler.get_routing_info(dpid, str(ip_packet.dstip))
        
        if next_hop is None and out_port is None:
            log.warning("No route to %s", ip_packet.dstip)
            return True
        
        if next_hop is None:
            next_hop = str(ip_packet.dstip)
        
        next_hop_mac = self.arp_handler.get_mac(next_hop)
        
        if next_hop_mac is None:
            router_mac = self.router_config[dpid]['mac']
            router_ip = self.router_config[dpid]['ip']
            self.arp_handler.send_arp_request(event.connection, router_mac, 
                                            router_ip, next_hop, out_port)
            self.arp_handler.queue_packet(next_hop, dpid, event.port, packet, event.connection)
            return True
        
        router_mac = self.router_config[dpid]['mac']
        
        if tcp_packet:
            self.flow_installer.install_tcp_flow(
                event.connection, dpid, str(ip_packet.srcip), str(ip_packet.dstip),
                src_port, dst_port, out_port, next_hop_mac, router_mac
            )
        elif udp_packet:
            self.flow_installer.install_udp_flow(
                event.connection, dpid, str(ip_packet.srcip), str(ip_packet.dstip),
                src_port, dst_port, out_port, next_hop_mac, router_mac
            )
        elif icmp_packet:
            self.flow_installer.install_icmp_flow(
                event.connection, dpid, str(ip_packet.srcip), str(ip_packet.dstip),
                out_port, next_hop_mac, router_mac
            )
        else:
            self.flow_installer.install_flow(
                event.connection, dpid, str(ip_packet.srcip), str(ip_packet.dstip), 
                proto, out_port, next_hop_mac, router_mac
            )
        
        packet.src = EthAddr(router_mac)
        packet.dst = EthAddr(next_hop_mac)
        ip_packet.ttl -= 1
        
        if ip_packet.ttl <= 0:
            log.warning("TTL expired")
            return True
        
        msg = of.ofp_packet_out()
        msg.data = event.ofp
        msg.actions.append(of.ofp_action_output(port=out_port))
        event.connection.send(msg)
        
        log.info("Forwarded packet to %s via port %d", next_hop, out_port)
        return True
    
    def _handle_l2_switch(self, event, packet):
        """L2 switching for non-IP packets"""
        dpid = event.dpid
        
        if packet.dst in self.mac_to_port[dpid]:
            out_port = self.mac_to_port[dpid][packet.dst]
        else:
            out_port = of.OFPP_FLOOD
        
        if out_port != of.OFPP_FLOOD:
            msg = of.ofp_flow_mod()
            msg.match = of.ofp_match.from_packet(packet, event.port)
            msg.idle_timeout = 60
            msg.hard_timeout = 300
            msg.actions.append(of.ofp_action_output(port=out_port))
            msg.data = event.ofp
            event.connection.send(msg)
        else:
            msg = of.ofp_packet_out()
            msg.data = event.ofp
            msg.actions.append(of.ofp_action_output(port=out_port))
            event.connection.send(msg)
    
    def _handle_PortStatsReceived(self, event):
        """Handle port statistics"""
        self.monitor.handle_port_stats(event)
    
    def _handle_FlowStatsReceived(self, event):
        """Handle flow statistics"""
        self.monitor.handle_flow_stats(event)


def launch():
    """Start SDN Router controller"""
    core.registerNew(SDNRouter)
    log.info("SDN Router started")