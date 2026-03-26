"""
Packet Parser Module
Provides detailed packet parsing and protocol analysis.
"""

from typing import Dict, Any, Optional
try:
    from scapy.layers.l2 import Ether, ARP
    from scapy.layers.inet import IP, TCP, UDP, ICMP
    from scapy.layers.inet6 import IPv6
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.packet import Packet
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class PacketParser:
    """Parse packets and extract detailed protocol information."""
    
    def parse_packet_layers(self, packet) -> Dict[str, Dict]:
        """Parse packet and return hierarchical layer information."""
        layers = {}
        
        if not SCAPY_AVAILABLE or packet is None:
            return layers
        
        # Frame layer (metadata)
        layers['Frame'] = self._parse_frame(packet)
        
        # Ethernet layer
        if packet.haslayer(Ether):
            layers['Ethernet'] = self._parse_ethernet(packet[Ether])
        
        # ARP layer
        if packet.haslayer('ARP'):
            layers['ARP'] = self._parse_arp(packet['ARP'])
        
        # IP layer
        if packet.haslayer(IP):
            layers['IP'] = self._parse_ip(packet[IP])
        
        # IPv6 layer
        if packet.haslayer(IPv6):
            layers['IPv6'] = self._parse_ipv6(packet[IPv6])
        
        # TCP layer
        if packet.haslayer(TCP):
            layers['TCP'] = self._parse_tcp(packet[TCP])
        
        # UDP layer
        if packet.haslayer(UDP):
            layers['UDP'] = self._parse_udp(packet[UDP])
        
        # ICMP layer
        if packet.haslayer(ICMP):
            layers['ICMP'] = self._parse_icmp(packet[ICMP])
        
        # HTTP layer
        if packet.haslayer(HTTPRequest):
            layers['HTTP'] = self._parse_http_request(packet[HTTPRequest])
        elif packet.haslayer(HTTPResponse):
            layers['HTTP'] = self._parse_http_response(packet[HTTPResponse])
        
        return layers
    
    def _parse_frame(self, packet) -> Dict:
        """Parse frame metadata."""
        return {
            'summary': f'Frame ({len(packet)} bytes)',
            'fields': {
                'Frame Length': f'{len(packet)} bytes',
                'Capture Length': f'{len(packet)} bytes',
            }
        }
    
    def _parse_ethernet(self, eth) -> Dict:
        """Parse Ethernet layer."""
        # Determine Ethernet type
        type_names = {
            0x0800: 'IPv4',
            0x0806: 'ARP',
            0x86DD: 'IPv6',
        }
        eth_type = type_names.get(eth.type, f'0x{eth.type:04x}')
        
        return {
            'summary': f'Ethernet II, Src: {eth.src}, Dst: {eth.dst}',
            'fields': {
                'Destination': eth.dst,
                'Source': eth.src,
                'Type': f'{eth_type} (0x{eth.type:04x})',
            }
        }
    
    def _parse_arp(self, arp) -> Dict:
        """Parse ARP layer."""
        op_names = {1: 'request', 2: 'reply'}
        operation = op_names.get(arp.op, f'Unknown ({arp.op})')
        
        return {
            'summary': f'ARP ({operation})',
            'fields': {
                'Hardware type': f'{arp.hwtype}',
                'Protocol type': f'0x{arp.ptype:04x}',
                'Hardware size': f'{arp.hwlen}',
                'Protocol size': f'{arp.plen}',
                'Opcode': f'{operation} ({arp.op})',
                'Sender MAC address': arp.hwsrc,
                'Sender IP address': arp.psrc,
                'Target MAC address': arp.hwdst,
                'Target IP address': arp.pdst,
            }
        }
    
    def _parse_ip(self, ip) -> Dict:
        """Parse IPv4 layer."""
        protocol_names = {
            1: 'ICMP',
            6: 'TCP',
            17: 'UDP',
        }
        protocol = protocol_names.get(ip.proto, f'{ip.proto}')
        
        return {
            'summary': f'Internet Protocol Version 4, Src: {ip.src}, Dst: {ip.dst}',
            'fields': {
                'Version': '4',
                'Header Length': f'{ip.ihl * 4} bytes',
                'Total Length': f'{ip.len}',
                'Identification': f'0x{ip.id:04x} ({ip.id})',
                'Flags': self._ip_flags_to_str(ip.flags),
                'Fragment offset': f'{ip.frag}',
                'Time to live': f'{ip.ttl}',
                'Protocol': f'{protocol} ({ip.proto})',
                'Header checksum': f'0x{ip.chksum:04x}',
                'Source': ip.src,
                'Destination': ip.dst,
            }
        }
    
    def _parse_ipv6(self, ipv6) -> Dict:
        """Parse IPv6 layer."""
        protocol_names = {
            6: 'TCP',
            17: 'UDP',
            58: 'ICMPv6',
        }
        protocol = protocol_names.get(ipv6.nh, f'{ipv6.nh}')
        
        return {
            'summary': f'Internet Protocol Version 6, Src: {ipv6.src}, Dst: {ipv6.dst}',
            'fields': {
                'Version': '6',
                'Traffic Class': f'0x{ipv6.tc:02x}',
                'Flow Label': f'0x{ipv6.fl:05x}',
                'Payload Length': f'{ipv6.plen}',
                'Next Header': f'{protocol} ({ipv6.nh})',
                'Hop Limit': f'{ipv6.hlim}',
                'Source': ipv6.src,
                'Destination': ipv6.dst,
            }
        }
    
    def _parse_tcp(self, tcp) -> Dict:
        """Parse TCP layer."""
        flags_str = self._tcp_flags_detail(tcp.flags)
        
        return {
            'summary': f'Transmission Control Protocol, Src Port: {tcp.sport}, Dst Port: {tcp.dport}',
            'fields': {
                'Source Port': f'{tcp.sport}',
                'Destination Port': f'{tcp.dport}',
                'Sequence number': f'{tcp.seq}',
                'Acknowledgment number': f'{tcp.ack}',
                'Header Length': f'{tcp.dataofs * 4} bytes',
                'Flags': f'0x{tcp.flags.value:03x} ({flags_str})',
                'Window size value': f'{tcp.window}',
                'Checksum': f'0x{tcp.chksum:04x}',
                'Urgent pointer': f'{tcp.urgptr}',
            }
        }
    
    def _parse_udp(self, udp) -> Dict:
        """Parse UDP layer."""
        return {
            'summary': f'User Datagram Protocol, Src Port: {udp.sport}, Dst Port: {udp.dport}',
            'fields': {
                'Source Port': f'{udp.sport}',
                'Destination Port': f'{udp.dport}',
                'Length': f'{udp.len}',
                'Checksum': f'0x{udp.chksum:04x}',
            }
        }
    
    def _parse_icmp(self, icmp) -> Dict:
        """Parse ICMP layer."""
        type_names = {
            0: 'Echo (ping) reply',
            3: 'Destination unreachable',
            8: 'Echo (ping) request',
            11: 'Time exceeded',
        }
        icmp_type = type_names.get(icmp.type, f'Type {icmp.type}')
        
        return {
            'summary': f'Internet Control Message Protocol ({icmp_type})',
            'fields': {
                'Type': f'{icmp.type} ({icmp_type})',
                'Code': f'{icmp.code}',
                'Checksum': f'0x{icmp.chksum:04x}',
                'Identifier': f'{icmp.id}',
                'Sequence number': f'{icmp.seq}',
            }
        }
    
    def _parse_http_request(self, http) -> Dict:
        """Parse HTTP request."""
        fields = {}
        
        try:
            if hasattr(http, 'Method'):
                fields['Method'] = http.Method.decode('utf-8', errors='replace')
            if hasattr(http, 'Path'):
                fields['Path'] = http.Path.decode('utf-8', errors='replace')
            if hasattr(http, 'Http_Version'):
                fields['Version'] = http.Http_Version.decode('utf-8', errors='replace')
            if hasattr(http, 'Host'):
                fields['Host'] = http.Host.decode('utf-8', errors='replace')
            if hasattr(http, 'User_Agent'):
                fields['User-Agent'] = http.User_Agent.decode('utf-8', errors='replace')
        except:
            pass
        
        method = fields.get('Method', 'UNKNOWN')
        path = fields.get('Path', '/')
        
        return {
            'summary': f'Hypertext Transfer Protocol ({method} {path})',
            'fields': fields
        }
    
    def _parse_http_response(self, http) -> Dict:
        """Parse HTTP response."""
        fields = {}
        
        try:
            if hasattr(http, 'Status_Code'):
                fields['Status Code'] = http.Status_Code.decode('utf-8', errors='replace')
            if hasattr(http, 'Reason_Phrase'):
                fields['Reason Phrase'] = http.Reason_Phrase.decode('utf-8', errors='replace')
            if hasattr(http, 'Http_Version'):
                fields['Version'] = http.Http_Version.decode('utf-8', errors='replace')
        except:
            pass
        
        status = fields.get('Status Code', '???')
        
        return {
            'summary': f'Hypertext Transfer Protocol (Response {status})',
            'fields': fields
        }
    
    def _ip_flags_to_str(self, flags) -> str:
        """Convert IP flags to string."""
        flag_str = ''
        if flags & 0x02:
            flag_str += 'DF (Don\'t Fragment) '
        if flags & 0x04:
            flag_str += 'MF (More Fragments) '
        return flag_str.strip() or 'None'
    
    def _tcp_flags_detail(self, flags) -> str:
        """Convert TCP flags to detailed string."""
        flag_list = []
        if flags & 0x01: flag_list.append('FIN')
        if flags & 0x02: flag_list.append('SYN')
        if flags & 0x04: flag_list.append('RST')
        if flags & 0x08: flag_list.append('PSH')
        if flags & 0x10: flag_list.append('ACK')
        if flags & 0x20: flag_list.append('URG')
        return ', '.join(flag_list) if flag_list else 'None'
