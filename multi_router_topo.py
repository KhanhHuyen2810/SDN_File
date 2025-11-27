"""
Multi-Router Topology for POX
Topology with 3 subnets and 3 OpenFlow switches as routers
"""

from mininet.topo import Topo
from mininet.net import Mininet
from mininet.node import RemoteController, OVSKernelSwitch
from mininet.cli import CLI
from mininet.log import setLogLevel, info
from mininet.link import TCLink
import os


class MultiRouterTopo(Topo):
    
    def build(self):
        s1 = self.addSwitch('s1', dpid='0000000000000001')
        s2 = self.addSwitch('s2', dpid='0000000000000002')
        s3 = self.addSwitch('s3', dpid='0000000000000003')
        
        h1 = self.addHost('h1', ip='10.0.1.10/24', 
                         defaultRoute='via 10.0.1.1',
                         mac='00:00:00:00:01:01')
        h2 = self.addHost('h2', ip='10.0.1.20/24',
                         defaultRoute='via 10.0.1.1',
                         mac='00:00:00:00:01:02')
        
        h3 = self.addHost('h3', ip='10.0.2.10/24',
                         defaultRoute='via 10.0.2.1',
                         mac='00:00:00:00:02:01')
        h4 = self.addHost('h4', ip='10.0.2.20/24',
                         defaultRoute='via 10.0.2.1',
                         mac='00:00:00:00:02:02')
        
        h5 = self.addHost('h5', ip='10.0.3.10/24',
                         defaultRoute='via 10.0.3.1',
                         mac='00:00:00:00:03:01')
        h6 = self.addHost('h6', ip='10.0.3.20/24',
                         defaultRoute='via 10.0.3.1',
                         mac='00:00:00:00:03:02')
        
        self.addLink(h1, s1, port2=3)
        self.addLink(h2, s1, port2=4)
        
        self.addLink(h3, s2, port2=4)
        self.addLink(h4, s2, port2=5)
        
        self.addLink(h5, s3, port2=3)
        self.addLink(h6, s3, port2=4)
        
        self.addLink(s1, s2, port1=1, port2=1)
        self.addLink(s2, s3, port1=2, port2=1)
        self.addLink(s2, s3, port1=2, port2=2)

def run_topology():
    """Run topology with POX controller"""
    setLogLevel('info')
    
    topo = MultiRouterTopo()
    
    info('*** IMPORTANT: You need to start POX controller separately!\n')
    info('*** In another terminal, run:\n')
    info('***   cd ~/pox\n')
    info('***   python pox.py log.level --DEBUG openflow.of_01 --port=6633 controller\n')
    info('***\n')
    info('*** Press ENTER when POX controller is running...')
    raw_input()
    
    info('*** Creating network\n')
    
    net = Mininet(
        topo=topo,
        controller=lambda name: RemoteController(
            name, ip='127.0.0.1', port=6633
        ),
        switch=OVSKernelSwitch,
        link=TCLink,
        autoSetMacs=False
    )
    
    info('*** Starting network\n')
    net.start()
    
    info('*** Disabling IPv6\n')
    for host in net.hosts:
        host.cmd('sysctl -w net.ipv6.conf.all.disable_ipv6=1 2>&1 > /dev/null')
        host.cmd('sysctl -w net.ipv6.conf.default.disable_ipv6=1 2>&1 > /dev/null')
    
    info('*** Waiting for switches to connect to controller...\n')
    import time
    time.sleep(3)
    
    info('\n' + '='*80 + '\n')
    info('*** Network Information:\n')
    info('Subnet A (10.0.1.0/24): h1(10.0.1.10), h2(10.0.1.20) -> s1(10.0.1.1)\n')
    info('Subnet B (10.0.2.0/24): h3(10.0.2.10), h4(10.0.2.20) -> s2(10.0.2.1)\n')
    info('Subnet C (10.0.3.0/24): h5(10.0.3.10), h6(10.0.3.20) -> s3(10.0.3.1)\n')
    info('\n*** Testing commands:\n')
    info('  pingall              - Test connectivity between all hosts\n')
    info('  h1 ping -c3 h3       - Ping from h1 (subnet A) to h3 (subnet B)\n')
    info('  h1 ping -c3 h5       - Ping from h1 (subnet A) to h5 (subnet C)\n')
    info('  iperf h1 h6          - Test bandwidth between h1 and h6\n')
    info('  xterm h3 h1          - Open terminals to test firewall\n')
    info('\n*** Firewall testing:\n')
    info('  On h3: python -m SimpleHTTPServer 80\n')
    info('  On h1: wget 10.0.2.10    (should be blocked)\n')
    info('='*80 + '\n')
    
    info('*** Testing basic connectivity (this may take a moment)...\n')
    time.sleep(2)
    result = net.pingAll()
    
    if result == 0:
        info('*** SUCCESS: All hosts can communicate!\n')
    else:
        info('*** WARNING: Packet loss detected (%.2f%%). This is normal for first test.\n' % (result * 100))
        info('*** Try "pingall" again in CLI - packets should work after ARP learning.\n')
    
    info('\n*** Starting CLI\n')
    CLI(net)
    
    info('*** Stopping network\n')
    net.stop()


def test_firewall_rules():
    """Script to test firewall rules"""
    info('*** Firewall Test Instructions:\n')
    info('1. Start HTTP server on h3:\n')
    info('   mininet> h3 python -m SimpleHTTPServer 80 &\n')
    info('\n')
    info('2. Try to connect from h1 (should be BLOCKED):\n')
    info('   mininet> h1 wget -O - 10.0.2.10\n')
    info('\n')
    info('3. Test SSH (port 22, should be BLOCKED):\n')
    info('   mininet> h3 nc -l 22 &\n')
    info('   mininet> h1 nc -zv 10.0.2.10 22\n')
    info('\n')
    info('4. Test allowed port (e.g., port 8080):\n')
    info('   mininet> h3 python -m SimpleHTTPServer 8080 &\n')
    info('   mininet> h1 wget -O - 10.0.2.10:8080\n')


if __name__ == '__main__':
    if os.getuid() != 0:
        info('*** ERROR: This script must be run as root (use sudo)\n')
        exit(1)
    
    run_topology()