"""
Packet Sniffer Module
Handles packet capture using Scapy with threading for non-blocking operation.
"""

import threading
import time
from datetime import datetime
from typing import List, Dict, Optional, Callable

try:
    from scapy.all import sniff, get_if_list, wrpcap, rdpcap, Raw
    from scapy.layers.l2 import Ether, ARP
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.layers.dns import DNS
    from scapy.layers.snmp import SNMP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

from PyQt6.QtCore import QObject, pyqtSignal


class PacketSniffer(QObject):
    """Packet sniffer with threading support for real-time capture."""
    
    packet_captured = pyqtSignal(dict)
    capture_error = pyqtSignal(str)
    
    def __init__(self):
        super().__init__()
        self.capture_thread = None
        self.is_capturing = False
        self.interface = None
        self.packet_callback = None
        
        # Well-known port mappings
        self.port_protocols = {
            20: 'FTP-DATA', 21: 'FTP',
            22: 'SSH',
            23: 'Telnet',
            25: 'SMTP', 587: 'SMTP',
            53: 'DNS',
            67: 'DHCP', 68: 'DHCP',
            80: 'HTTP',
            110: 'POP3',
            143: 'IMAP', 993: 'IMAP',
            161: 'SNMP', 162: 'SNMP-TRAP',
            389: 'LDAP', 636: 'LDAPS',
            443: 'HTTPS',
            445: 'SMB',
            3306: 'MySQL',
            3389: 'RDP',
            5432: 'PostgreSQL',
            5900: 'VNC',
            8080: 'HTTP-ALT',
        }
    
    def get_interfaces(self) -> List[Dict]:
        """Get list of available network interfaces."""
        interfaces = []
        
        if not SCAPY_AVAILABLE:
            interfaces = [
                {'name': 'eth0', 'description': 'Ethernet Interface'},
                {'name': 'wlan0', 'description': 'Wireless Interface'},
                {'name': 'lo', 'description': 'Loopback Interface'},
            ]
            return interfaces
        
        try:
            iface_list = get_if_list()
            for iface in iface_list:
                interfaces.append({
                    'name': iface,
                    'description': f'Interface {iface}'
                })
        except Exception as e:
            print(f"Error getting interfaces: {e}")
            interfaces = [
                {'name': 'eth0', 'description': 'Ethernet Interface'},
                {'name': 'wlan0', 'description': 'Wireless Interface'},
                {'name': 'lo', 'description': 'Loopback Interface'},
            ]
        
        return interfaces
    
    def start_capture(self, interface: str, filter_expr: str = None):
        """Start packet capture in a separate thread."""
        if self.is_capturing:
            return
        
        self.interface = interface
        self.is_capturing = True
        
        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            args=(interface, filter_expr),
            daemon=True
        )
        self.capture_thread.start()
    
    def stop_capture(self):
        """Stop packet capture."""
        self.is_capturing = False
        
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=2.0)
    
    def _capture_loop(self, interface: str, filter_expr: str = None):
        """Main capture loop running in separate thread."""
        if not SCAPY_AVAILABLE:
            self.capture_error.emit("Scapy not installed. Run: pip install scapy")
            self.is_capturing = False
            return
        
        try:
            def packet_handler(packet):
                if not self.is_capturing:
                    return
                
                try:
                    packet_data = self._parse_packet(packet)
                    self.packet_captured.emit(packet_data)
                except Exception as e:
                    print(f"Error parsing packet: {e}")
            
            sniff(
                iface=interface,
                prn=packet_handler,
                store=False,
                stop_filter=lambda x: not self.is_capturing
            )
            
        except PermissionError:
            self.capture_error.emit(
                "Permission denied. Run with sudo or set capabilities:\n"
                "sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)"
            )
            self.is_capturing = False
        except Exception as e:
            self.capture_error.emit(f"Capture error: {str(e)}")
            self.is_capturing = False
    
    def _parse_packet(self, packet) -> Dict:
        """Parse Scapy packet into dictionary."""
        packet_data = {
            'raw_packet': packet,
            'time': datetime.now().strftime('%H:%M:%S.%f')[:-3],
            'timestamp': time.time(),
            'length': len(packet),
            'protocol': 'UNKNOWN',
            'src': '',
            'dst': '',
            'src_port': 0,
            'dst_port': 0,
            'info': ''
        }
        
        # Parse Ethernet
        if packet.haslayer(Ether):
            eth = packet[Ether]
            packet_data['src_mac'] = eth.src
            packet_data['dst_mac'] = eth.dst
        
        # Parse ARP
        if packet.haslayer(ARP):
            arp = packet[ARP]
            packet_data['protocol'] = 'ARP'
            packet_data['src'] = arp.psrc
            packet_data['dst'] = arp.pdst
            op_names = {1: 'request', 2: 'reply'}
            op = op_names.get(arp.op, f'op={arp.op}')
            if arp.op == 1:
                packet_data['info'] = f"Who has {arp.pdst}? Tell {arp.psrc}"
            else:
                packet_data['info'] = f"{arp.psrc} is at {arp.hwsrc}"
            return packet_data
        
        # Parse IP
        if packet.haslayer(IP):
            ip = packet[IP]
            packet_data['src'] = ip.src
            packet_data['dst'] = ip.dst
            packet_data['ttl'] = ip.ttl
            packet_data['protocol'] = self._get_ip_protocol_name(ip.proto)
            
            # Parse transport layer
            if packet.haslayer(TCP):
                self._parse_tcp(packet, packet_data)
            elif packet.haslayer(UDP):
                self._parse_udp(packet, packet_data)
            elif packet.haslayer(ICMP):
                self._parse_icmp(packet, packet_data)
        
        # Parse IPv6
        elif packet.haslayer(IPv6):
            ipv6 = packet[IPv6]
            packet_data['src'] = ipv6.src
            packet_data['dst'] = ipv6.dst
            packet_data['protocol'] = 'IPv6'
            
            if packet.haslayer(TCP):
                self._parse_tcp(packet, packet_data)
            elif packet.haslayer(UDP):
                self._parse_udp(packet, packet_data)
        
        # Default info
        if not packet_data['info']:
            if packet_data['src'] and packet_data['dst']:
                packet_data['info'] = f"{packet_data['src']} → {packet_data['dst']}"
            else:
                packet_data['info'] = f"Len={packet_data['length']}"
        
        return packet_data
    
    def _get_ip_protocol_name(self, proto_num: int) -> str:
        """Get protocol name from IP protocol number."""
        protocols = {
            1: 'ICMP',
            2: 'IGMP',
            6: 'TCP',
            17: 'UDP',
            41: 'IPv6',
            47: 'GRE',
            50: 'ESP',
            51: 'AH',
            58: 'ICMPv6',
        }
        return protocols.get(proto_num, f'IP-{proto_num}')
    
    def _parse_tcp(self, packet, packet_data):
        """Parse TCP layer."""
        tcp = packet[TCP]
        packet_data['src_port'] = tcp.sport
        packet_data['dst_port'] = tcp.dport
        packet_data['seq'] = tcp.seq
        packet_data['ack'] = tcp.ack
        packet_data['flags'] = tcp.flags
        packet_data['window'] = tcp.window
        
        flags_str = self._tcp_flags_to_str(tcp.flags)
        
        # Detect application protocol
        detected_proto = self._detect_tcp_protocol(packet, tcp.sport, tcp.dport)
        if detected_proto:
            packet_data['protocol'] = detected_proto
        
        # Build info string
        if packet.haslayer(HTTPRequest):
            http = packet[HTTPRequest]
            method = http.Method.decode() if hasattr(http.Method, 'decode') else str(http.Method)
            path = http.Path.decode() if hasattr(http.Path, 'decode') else str(http.Path)
            packet_data['info'] = f"{method} {path}"
        elif packet.haslayer(HTTPResponse):
            http = packet[HTTPResponse]
            status = http.Status_Code.decode() if hasattr(http.Status_Code, 'decode') else str(http.Status_Code)
            packet_data['info'] = f"HTTP {status}"
        else:
            packet_data['info'] = f"{tcp.sport} → {tcp.dport} [{flags_str}] Seq={tcp.seq}"
    
    def _parse_udp(self, packet, packet_data):
        """Parse UDP layer."""
        udp = packet[UDP]
        packet_data['src_port'] = udp.sport
        packet_data['dst_port'] = udp.dport
        packet_data['protocol'] = 'UDP'
        
        # Detect application protocol
        detected_proto = self._detect_udp_protocol(packet, udp.sport, udp.dport)
        if detected_proto:
            packet_data['protocol'] = detected_proto
        
        # DNS detection
        if packet.haslayer(DNS):
            dns = packet[DNS]
            if dns.qr == 0:
                packet_data['info'] = f"DNS Query"
            else:
                packet_data['info'] = f"DNS Response ({dns.ancount} answers)"
        else:
            packet_data['info'] = f"{udp.sport} → {udp.dport} Len={udp.len}"
    
    def _parse_icmp(self, packet, packet_data):
        """Parse ICMP layer."""
        icmp = packet[ICMP]
        packet_data['protocol'] = 'ICMP'
        packet_data['icmp_type'] = icmp.type
        packet_data['icmp_code'] = icmp.code
        
        type_names = {
            0: 'Echo Reply',
            3: 'Destination Unreachable',
            5: 'Redirect',
            8: 'Echo Request',
            11: 'Time Exceeded',
        }
        type_name = type_names.get(icmp.type, f'Type {icmp.type}')
        packet_data['info'] = f"{type_name} id={icmp.id} seq={icmp.seq}"
    
    def _detect_tcp_protocol(self, packet, src_port: int, dst_port: int) -> Optional[str]:
        """Detect application protocol from TCP ports or payload."""
        # Check well-known ports
        for port in [src_port, dst_port]:
            if port in self.port_protocols:
                return self.port_protocols[port]
        
        # HTTP detection from payload
        if packet.haslayer(Raw):
            payload = packet[Raw].load
            if payload.startswith((b'GET ', b'POST ', b'PUT ', b'DELETE ', b'HEAD ',
                                   b'HTTP/1.0', b'HTTP/1.1', b'HTTP/2')):
                return 'HTTP'
            if b'SSH-' in payload[:10]:
                return 'SSH'
            if b'220 ' in payload[:10] and b'FTP' in payload[:100]:
                return 'FTP'
            if b'220 ' in payload[:10] and b'SMTP' in payload[:100]:
                return 'SMTP'
            if b'+OK' in payload[:10] or b'-ERR' in payload[:10]:
                return 'POP3'
            if b'* OK' in payload[:10] or b'* BYE' in payload[:10]:
                return 'IMAP'
        
        return None
    
    def _detect_udp_protocol(self, packet, src_port: int, dst_port: int) -> Optional[str]:
        """Detect application protocol from UDP ports."""
        for port in [src_port, dst_port]:
            if port in self.port_protocols:
                return self.port_protocols[port]
        
        return None
    
    def _tcp_flags_to_str(self, flags) -> str:
        """Convert TCP flags to string representation."""
        flag_str = ''
        if flags & 0x01: flag_str += 'F'  # FIN
        if flags & 0x02: flag_str += 'S'  # SYN
        if flags & 0x04: flag_str += 'R'  # RST
        if flags & 0x08: flag_str += 'P'  # PSH
        if flags & 0x10: flag_str += 'A'  # ACK
        if flags & 0x20: flag_str += 'U'  # URG
        return flag_str if flag_str else '-'
    
    def save_to_file(self, filepath: str, packets: List[Dict]):
        """Save captured packets to pcap file."""
        if not SCAPY_AVAILABLE:
            raise ImportError("Scapy not installed")
        
        raw_packets = [p['raw_packet'] for p in packets if 'raw_packet' in p]
        wrpcap(filepath, raw_packets)
    
    def load_from_file(self, filepath: str) -> List[Dict]:
        """Load packets from pcap file."""
        if not SCAPY_AVAILABLE:
            raise ImportError("Scapy not installed")
        
        packets = rdpcap(filepath)
        parsed_packets = []
        
        for i, packet in enumerate(packets):
            packet_data = self._parse_packet(packet)
            packet_data['number'] = i + 1
            parsed_packets.append(packet_data)
        
        return parsed_packets
