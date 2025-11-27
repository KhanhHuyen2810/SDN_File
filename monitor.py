"""
Monitor Module for POX
Collect and display network traffic statistics
"""

from pox.lib.recoco import Timer
import pox.openflow.libopenflow_01 as of
from collections import defaultdict
from pox.core import core

log = core.getLogger()


class Monitor:
    def __init__(self):
        self.port_stats = defaultdict(dict)
        self.flow_stats = defaultdict(list)
        self.host_stats = defaultdict(lambda: {'tx_bytes': 0, 'rx_bytes': 0})
        self.proto_stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'OTHER': 0}
        
        self.connections = {}
        self.INTERVAL = 5
        self.timer = None
        
    def start(self, connections):
        """Start monitoring"""
        self.connections = connections
        self.timer = Timer(self.INTERVAL, self._monitor_loop, recurring=True)
        log.info("Monitor started with %d second interval", self.INTERVAL)
    
    def _monitor_loop(self):
        """Main monitoring loop"""
        for dpid, connection in self.connections.items():
            self._request_stats(connection)
        
        Timer(1, self._display_stats, recurring=False)
    
    def _request_stats(self, connection):
        """Request statistics from switch"""
        connection.send(of.ofp_stats_request(body=of.ofp_port_stats_request()))
        connection.send(of.ofp_stats_request(body=of.ofp_flow_stats_request()))
        connection.send(of.ofp_stats_request(body=of.ofp_aggregate_stats_request()))
    
    def handle_port_stats(self, event):
        """Handle port statistics reply"""
        dpid = event.connection.dpid
        
        for stat in event.stats:
            port_no = stat.port_no
            
            if port_no < of.OFPP_MAX:
                self.port_stats[dpid][port_no] = {
                    'tx_bytes': stat.tx_bytes,
                    'rx_bytes': stat.rx_bytes,
                    'tx_packets': stat.tx_packets,
                    'rx_packets': stat.rx_packets
                }
    
    def handle_flow_stats(self, event):
        """Handle flow statistics reply"""
        dpid = event.connection.dpid
        
        self.flow_stats[dpid] = []
        temp_proto_stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'OTHER': 0}
        
        for stat in event.stats:
            match = stat.match
            byte_count = stat.byte_count
            packet_count = stat.packet_count
            
            self.flow_stats[dpid].append({
                'match': match,
                'byte_count': byte_count,
                'packet_count': packet_count,
                'priority': stat.priority
            })
            
            if match.nw_src:
                src_ip = str(match.nw_src)
                self.host_stats[src_ip]['tx_bytes'] += byte_count
            
            if match.nw_dst:
                dst_ip = str(match.nw_dst)
                self.host_stats[dst_ip]['rx_bytes'] += byte_count
            
            if match.nw_proto:
                proto = match.nw_proto
                if proto == 6:
                    temp_proto_stats['TCP'] += byte_count
                elif proto == 17:
                    temp_proto_stats['UDP'] += byte_count
                elif proto == 1:
                    temp_proto_stats['ICMP'] += byte_count
                else:
                    temp_proto_stats['OTHER'] += byte_count
        
        for proto, count in temp_proto_stats.items():
            self.proto_stats[proto] = max(self.proto_stats[proto], count)
    
    def _display_stats(self):
        """Display statistics"""
        log.info("=" * 80)
        log.info("NETWORK STATISTICS")
        log.info("=" * 80)
        
        log.info("\n--- PORT STATISTICS ---")
        for dpid, ports in self.port_stats.items():
            log.info("Switch s%d:", dpid)
            for port_no, stats in sorted(ports.items()):
                log.info("  Port %d: TX=%s (%s pkts), RX=%s (%s pkts)",
                        port_no,
                        self._format_bytes(stats['tx_bytes']), stats['tx_packets'],
                        self._format_bytes(stats['rx_bytes']), stats['rx_packets'])
        
        log.info("\n--- HOST STATISTICS ---")
        sorted_hosts = sorted(self.host_stats.items(), 
                            key=lambda x: x[1]['tx_bytes'] + x[1]['rx_bytes'], 
                            reverse=True)
        for ip, stats in sorted_hosts[:10]:
            if stats['tx_bytes'] > 0 or stats['rx_bytes'] > 0:
                log.info("Host %s: TX=%s, RX=%s",
                        ip,
                        self._format_bytes(stats['tx_bytes']),
                        self._format_bytes(stats['rx_bytes']))
        
        log.info("\n--- PROTOCOL STATISTICS ---")
        total = sum(self.proto_stats.values())
        for proto, bytes_count in sorted(self.proto_stats.items()):
            percentage = (bytes_count / float(total) * 100) if total > 0 else 0
            log.info("%s: %s (%.2f%%)",
                    proto,
                    self._format_bytes(bytes_count),
                    percentage)
        
        log.info("\n--- TOP FLOWS (by bytes) ---")
        all_flows = []
        for dpid, flows in self.flow_stats.items():
            for flow in flows:
                if flow['byte_count'] > 0:
                    all_flows.append((dpid, flow))
        
        all_flows.sort(key=lambda x: x[1]['byte_count'], reverse=True)
        
        for i, (dpid, flow) in enumerate(all_flows[:10]):
            log.info("%d. s%d: %s - %s (%d pkts)",
                    i+1, dpid,
                    self._format_match(flow['match']),
                    self._format_bytes(flow['byte_count']),
                    flow['packet_count'])
        
        log.info("=" * 80)
    
    def _format_bytes(self, bytes_count):
        """Format bytes to human readable"""
        for unit in ['B', 'KB', 'MB', 'GB']:
            if bytes_count < 1024.0:
                return "%3.2f %s" % (bytes_count, unit)
            bytes_count /= 1024.0
        return "%.2f TB" % bytes_count
    
    def _format_match(self, match):
        """Format match fields"""
        parts = []
        
        if match.nw_src:
            parts.append("src=%s" % match.nw_src)
        if match.nw_dst:
            parts.append("dst=%s" % match.nw_dst)
        
        if match.nw_proto:
            proto = match.nw_proto
            if proto == 6:
                parts.append("TCP")
                if match.tp_src:
                    parts.append("sport=%d" % match.tp_src)
                if match.tp_dst:
                    parts.append("dport=%d" % match.tp_dst)
            elif proto == 17:
                parts.append("UDP")
                if match.tp_src:
                    parts.append("sport=%d" % match.tp_src)
                if match.tp_dst:
                    parts.append("dport=%d" % match.tp_dst)
            elif proto == 1:
                parts.append("ICMP")
        
        return " ".join(parts) if parts else "any"
    
    def get_host_stats(self, ip=None):
        """Get host statistics"""
        if ip:
            return self.host_stats.get(ip, None)
        return dict(self.host_stats)
    
    def get_proto_stats(self):
        """Get protocol statistics"""
        return self.proto_stats.copy()
    
    def get_port_stats(self, dpid=None, port=None):
        """Get port statistics"""
        if dpid and port:
            return self.port_stats.get(dpid, {}).get(port, None)
        elif dpid:
            return self.port_stats.get(dpid, {})
        return dict(self.port_stats)
    
    def reset_stats(self):
        """Reset all statistics"""
        self.host_stats = defaultdict(lambda: {'tx_bytes': 0, 'rx_bytes': 0})
        self.proto_stats = {'TCP': 0, 'UDP': 0, 'ICMP': 0, 'OTHER': 0}
        log.info("Monitor: Statistics reset")