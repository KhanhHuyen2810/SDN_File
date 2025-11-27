"""
ARP Handler Module for POX
Handle ARP request/reply, manage ARP cache and packet queue
"""

from pox.lib.packet import ethernet, arp, ipv4
from pox.lib.addresses import IPAddr, EthAddr
import pox.openflow.libopenflow_01 as of
from pox.core import core

log = core.getLogger()


class ARPHandler:
    def __init__(self):
        # ARP cache: {ip: mac}
        self.arp_cache = {}
        # Packet queue: {ip: [(dpid, port, packet)]}
        self.packet_queue = {}
        
    def handle_arp(self, event, router_config):
        """
        Handle ARP packet
        """
        packet = event.parsed
        arp_packet = packet.find('arp')
        
        if not arp_packet:
            return False
        
        dpid = event.dpid
        
        if dpid not in router_config:
            return False
            
        router_ip = router_config[dpid]['ip']
        router_mac = router_config[dpid]['mac']
        
        # Save to ARP cache
        if str(arp_packet.protosrc) not in self.arp_cache:
            log.info("ARP: Learned %s -> %s", arp_packet.protosrc, arp_packet.hwsrc)
            self.arp_cache[str(arp_packet.protosrc)] = arp_packet.hwsrc
            
            # Process packet queue
            if str(arp_packet.protosrc) in self.packet_queue:
                log.info("ARP: Processing queued packets for %s", arp_packet.protosrc)
                for queued_dpid, queued_port, queued_pkt, queued_conn in self.packet_queue[str(arp_packet.protosrc)]:
                    self._send_packet(queued_conn, queued_port, queued_pkt)
                del self.packet_queue[str(arp_packet.protosrc)]

        
        # Handle ARP request
        if arp_packet.opcode == arp.REQUEST:
            if str(arp_packet.protodst) == router_ip:
                log.info("ARP: Reply to %s: %s is at %s", 
                        arp_packet.protosrc, router_ip, router_mac)
                self._send_arp_reply(event, router_mac, router_ip,
                                   arp_packet.hwsrc, arp_packet.protosrc)
                return True
        
        return False
    
    def _send_arp_reply(self, event, src_mac, src_ip, dst_mac, dst_ip):
        """Send ARP reply"""
        arp_reply = arp()
        arp_reply.hwsrc = EthAddr(src_mac)
        arp_reply.hwdst = dst_mac
        arp_reply.opcode = arp.REPLY
        arp_reply.protosrc = IPAddr(src_ip)
        arp_reply.protodst = dst_ip
        
        ether = ethernet()
        ether.type = ethernet.ARP_TYPE
        ether.src = EthAddr(src_mac)
        ether.dst = dst_mac
        ether.payload = arp_reply
        
        msg = of.ofp_packet_out()
        msg.data = ether.pack()
        msg.actions.append(of.ofp_action_output(port=event.port))
        event.connection.send(msg)
    
    def send_arp_request(self, connection, src_mac, src_ip, dst_ip, out_port):
        """Send ARP request to find MAC of dst_ip"""
        log.info("ARP: Sending request - Who has %s? Tell %s", dst_ip, src_ip)
        
        arp_request = arp()
        arp_request.hwsrc = EthAddr(src_mac)
        arp_request.hwdst = EthAddr("ff:ff:ff:ff:ff:ff")
        arp_request.opcode = arp.REQUEST
        arp_request.protosrc = IPAddr(src_ip)
        arp_request.protodst = IPAddr(dst_ip)
        
        ether = ethernet()
        ether.type = ethernet.ARP_TYPE
        ether.src = EthAddr(src_mac)
        ether.dst = EthAddr("ff:ff:ff:ff:ff:ff")
        ether.payload = arp_request
        
        msg = of.ofp_packet_out()
        msg.data = ether.pack()
        msg.actions.append(of.ofp_action_output(port=out_port))
        connection.send(msg)
    
    def queue_packet(self, dst_ip, dpid, port, packet, connection):
        """Queue packet waiting for ARP reply; store connection for correct switch"""
        if dst_ip not in self.packet_queue:
            self.packet_queue[dst_ip] = []
        # store connection so we can send the queued packet back on the correct switch
        self.packet_queue[dst_ip].append((dpid, port, packet, connection))
        log.info("ARP: Queued packet for %s (dpid=%s, port=%s)", dst_ip, dpid, port)

    
    def _send_packet(self, connection, port, packet):
        """Send queued packet using the provided switch connection"""
        msg = of.ofp_packet_out()
        msg.data = packet.pack()
        msg.actions.append(of.ofp_action_output(port=port))
        connection.send(msg)

    
    def get_mac(self, ip):
        """Get MAC from cache"""
        return self.arp_cache.get(str(ip), None)