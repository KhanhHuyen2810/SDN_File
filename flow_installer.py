"""
Flow Installer Module for POX
Install flow rules to optimize data plane performance
"""

import pox.openflow.libopenflow_01 as of
from pox.lib.addresses import IPAddr, EthAddr
from pox.core import core

log = core.getLogger()


class FlowInstaller:
    def __init__(self, arp_handler):
        self.arp_handler = arp_handler
        self.IDLE_TIMEOUT = 60
        self.HARD_TIMEOUT = 300
        self.PRIORITY_FLOW = 200
    
    def install_flow(self, connection, dpid, src_ip, dst_ip, ip_proto, 
                    out_port, next_hop_mac, router_mac):
        """Install flow for packet matching"""
        msg = of.ofp_flow_mod()
        msg.priority = self.PRIORITY_FLOW
        msg.idle_timeout = self.IDLE_TIMEOUT
        msg.hard_timeout = self.HARD_TIMEOUT
        
        msg.match.dl_type = 0x0800
        msg.match.nw_src = IPAddr(src_ip)
        msg.match.nw_dst = IPAddr(dst_ip)
        msg.match.nw_proto = ip_proto
        
        msg.actions.append(of.ofp_action_dl_addr.set_src(EthAddr(router_mac)))
        msg.actions.append(of.ofp_action_dl_addr.set_dst(EthAddr(next_hop_mac)))
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        connection.send(msg)
        
        log.info("FLOW: Installed forward flow on s%d: %s->%s proto=%d out_port=%d",
                dpid, src_ip, dst_ip, ip_proto, out_port)
    
    def install_bidirectional_flow(self, connection, dpid, src_ip, dst_ip, ip_proto,
                                  forward_port, reverse_port, 
                                  forward_next_mac, reverse_next_mac,
                                  router_mac):
        """Install bidirectional flows"""
        self.install_flow(connection, dpid, src_ip, dst_ip, ip_proto,
                         forward_port, forward_next_mac, router_mac)
        
        self.install_flow(connection, dpid, dst_ip, src_ip, ip_proto,
                         reverse_port, reverse_next_mac, router_mac)
        
        log.info("FLOW: Installed bidirectional flows on s%d: %s <-> %s",
                dpid, src_ip, dst_ip)
    
    def install_l2_flow(self, connection, dpid, in_port, dst_mac, out_port):
        """Install L2 learning switch flow"""
        msg = of.ofp_flow_mod()
        msg.priority = 10
        msg.idle_timeout = self.IDLE_TIMEOUT
        msg.hard_timeout = self.HARD_TIMEOUT
        
        msg.match.in_port = in_port
        msg.match.dl_dst = EthAddr(dst_mac)
        
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        connection.send(msg)
        
        log.info("FLOW: Installed L2 flow on s%d: port %d -> MAC %s -> port %d",
                dpid, in_port, dst_mac, out_port)
    
    def install_routing_flow(self, connection, dpid, dst_network, out_port, 
                           next_hop_mac, router_mac):
        """Install flow for entire subnet"""
        if '/' in dst_network:
            network_addr, prefix = dst_network.split('/')
            prefix = int(prefix)
            
            msg = of.ofp_flow_mod()
            msg.priority = self.PRIORITY_FLOW - 10
            msg.idle_timeout = 0
            msg.hard_timeout = 0
            
            msg.match.dl_type = 0x0800
            msg.match.nw_dst = (IPAddr(network_addr), prefix)
            
            msg.actions.append(of.ofp_action_dl_addr.set_src(EthAddr(router_mac)))
            msg.actions.append(of.ofp_action_dl_addr.set_dst(EthAddr(next_hop_mac)))
            msg.actions.append(of.ofp_action_nw_ttl.set_ttl(ttl=-1))
            msg.actions.append(of.ofp_action_output(port=out_port))
            
            connection.send(msg)
            
            log.info("FLOW: Installed routing flow on s%d: %s -> port %d",
                    dpid, dst_network, out_port)
    
    def install_tcp_flow(self, connection, dpid, src_ip, dst_ip, src_port, dst_port,
                        out_port, next_hop_mac, router_mac):
        """Install flow for specific TCP connection"""
        msg = of.ofp_flow_mod()
        msg.priority = self.PRIORITY_FLOW + 10
        msg.idle_timeout = self.IDLE_TIMEOUT
        msg.hard_timeout = self.HARD_TIMEOUT
        
        msg.match.dl_type = 0x0800
        msg.match.nw_proto = 6
        msg.match.nw_src = IPAddr(src_ip)
        msg.match.nw_dst = IPAddr(dst_ip)
        msg.match.tp_src = src_port
        msg.match.tp_dst = dst_port
        
        msg.actions.append(of.ofp_action_dl_addr.set_src(EthAddr(router_mac)))
        msg.actions.append(of.ofp_action_dl_addr.set_dst(EthAddr(next_hop_mac)))
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        connection.send(msg)
        
        log.info("FLOW: Installed TCP flow on s%d: %s:%d -> %s:%d",
                dpid, src_ip, src_port, dst_ip, dst_port)
    
    def install_udp_flow(self, connection, dpid, src_ip, dst_ip, src_port, dst_port,
                        out_port, next_hop_mac, router_mac):
        """Install flow for specific UDP connection"""
        msg = of.ofp_flow_mod()
        msg.priority = self.PRIORITY_FLOW + 10
        msg.idle_timeout = self.IDLE_TIMEOUT
        msg.hard_timeout = self.HARD_TIMEOUT
        
        msg.match.dl_type = 0x0800
        msg.match.nw_proto = 17
        msg.match.nw_src = IPAddr(src_ip)
        msg.match.nw_dst = IPAddr(dst_ip)
        msg.match.tp_src = src_port
        msg.match.tp_dst = dst_port
        
        msg.actions.append(of.ofp_action_dl_addr.set_src(EthAddr(router_mac)))
        msg.actions.append(of.ofp_action_dl_addr.set_dst(EthAddr(next_hop_mac)))
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        connection.send(msg)
        
        log.info("FLOW: Installed UDP flow on s%d: %s:%d -> %s:%d",
                dpid, src_ip, src_port, dst_ip, dst_port)
    
    def install_icmp_flow(self, connection, dpid, src_ip, dst_ip,
                         out_port, next_hop_mac, router_mac):
        """Install flow for ICMP packets"""
        msg = of.ofp_flow_mod()
        msg.priority = self.PRIORITY_FLOW
        msg.idle_timeout = self.IDLE_TIMEOUT
        msg.hard_timeout = self.HARD_TIMEOUT
        
        msg.match.dl_type = 0x0800
        msg.match.nw_proto = 1
        msg.match.nw_src = IPAddr(src_ip)
        msg.match.nw_dst = IPAddr(dst_ip)
        
        msg.actions.append(of.ofp_action_dl_addr.set_src(EthAddr(router_mac)))
        msg.actions.append(of.ofp_action_dl_addr.set_dst(EthAddr(next_hop_mac)))
        msg.actions.append(of.ofp_action_output(port=out_port))
        
        connection.send(msg)
        
        log.info("FLOW: Installed ICMP flow on s%d: %s -> %s",
                dpid, src_ip, dst_ip)
    
    def delete_all_flows(self, connection):
        """Delete all flows"""
        msg = of.ofp_flow_mod(command=of.OFPFC_DELETE)
        connection.send(msg)
        log.info("FLOW: Deleted all flows")