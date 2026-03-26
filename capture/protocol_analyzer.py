"""
Protocol Analyzer Module
Analyzes requests and responses for various protocols.
"""

from typing import Dict, List, Optional, Any
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import Raw
    from scapy.layers.http import HTTPRequest, HTTPResponse
    from scapy.layers.inet import TCP, UDP
    from scapy.layers.dns import DNS, DNSQR, DNSRR
    from scapy.layers.snmp import SNMP
    from scapy.layers.ldap import LDAP
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False


class ProtocolSession:
    """Represents a protocol session/connection."""
    
    def __init__(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str):
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.requests = []
        self.responses = []
        self.start_time = datetime.now()
        self.last_activity = datetime.now()
        self.session_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
    
    def add_request(self, data: Dict):
        """Add request to session."""
        self.requests.append({
            'timestamp': datetime.now(),
            'data': data
        })
        self.last_activity = datetime.now()
    
    def add_response(self, data: Dict):
        """Add response to session."""
        self.responses.append({
            'timestamp': datetime.now(),
            'data': data
        })
        self.last_activity = datetime.now()
    
    def get_summary(self) -> str:
        """Get session summary."""
        return f"{self.protocol}: {self.src_ip}:{self.src_port} ↔ {self.dst_ip}:{self.dst_port} ({len(self.requests)} req, {len(self.responses)} resp)"


class ProtocolAnalyzer:
    """Analyzes various protocols and tracks sessions."""
    
    def __init__(self):
        self.sessions = {}  # session_id -> ProtocolSession
        self.http_sessions = defaultdict(list)
        self.ftp_sessions = defaultdict(list)
        self.ssh_sessions = defaultdict(list)
        self.smtp_sessions = defaultdict(list)
        self.pop3_sessions = defaultdict(list)
        self.imap_sessions = defaultdict(list)
        self.dns_queries = defaultdict(list)
        self.ldap_sessions = defaultdict(list)
        self.snmp_sessions = defaultdict(list)
        self.telnet_sessions = defaultdict(list)
    
    def analyze_packet(self, packet_data: Dict, raw_packet) -> Optional[Dict]:
        """Analyze a packet and extract protocol-specific information."""
        if not SCAPY_AVAILABLE:
            return None
        
        protocol = packet_data.get('protocol', '')
        src_ip = packet_data.get('src', '')
        dst_ip = packet_data.get('dst', '')
        src_port = packet_data.get('src_port', 0)
        dst_port = packet_data.get('dst_port', 0)
        
        result = None
        
        # HTTP Analysis
        if protocol == 'HTTP' or dst_port == 80 or src_port == 80:
            result = self._analyze_http(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # HTTPS Analysis (limited - encrypted)
        elif dst_port == 443 or src_port == 443:
            result = self._analyze_https(packet_data)
        
        # FTP Analysis
        elif dst_port == 21 or src_port == 21 or dst_port == 20 or src_port == 20:
            result = self._analyze_ftp(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # SSH Analysis
        elif dst_port == 22 or src_port == 22:
            result = self._analyze_ssh(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # SMTP Analysis
        elif dst_port == 25 or src_port == 25 or dst_port == 587 or src_port == 587:
            result = self._analyze_smtp(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # POP3 Analysis
        elif dst_port == 110 or src_port == 110:
            result = self._analyze_pop3(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # IMAP Analysis
        elif dst_port == 143 or src_port == 143 or dst_port == 993 or src_port == 993:
            result = self._analyze_imap(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # DNS Analysis
        elif dst_port == 53 or src_port == 53:
            result = self._analyze_dns(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # LDAP/Active Directory Analysis
        elif dst_port == 389 or src_port == 389 or dst_port == 636 or src_port == 636:
            result = self._analyze_ldap(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # SNMP Analysis
        elif dst_port == 161 or src_port == 161 or dst_port == 162 or src_port == 162:
            result = self._analyze_snmp(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        # Telnet Analysis
        elif dst_port == 23 or src_port == 23:
            result = self._analyze_telnet(raw_packet, src_ip, src_port, dst_ip, dst_port)
        
        return result
    
    def _analyze_http(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze HTTP traffic."""
        result = {
            'protocol': 'HTTP',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(HTTPRequest):
                http = packet[HTTPRequest]
                result['type'] = 'request'
                result['method'] = http.Method.decode('utf-8', errors='replace') if hasattr(http, 'Method') else 'UNKNOWN'
                result['path'] = http.Path.decode('utf-8', errors='replace') if hasattr(http, 'Path') else '/'
                result['version'] = http.Http_Version.decode('utf-8', errors='replace') if hasattr(http, 'Http_Version') else 'HTTP/1.1'
                result['host'] = http.Host.decode('utf-8', errors='replace') if hasattr(http, 'Host') else ''
                result['user_agent'] = http.User_Agent.decode('utf-8', errors='replace') if hasattr(http, 'User_Agent') else ''
                result['summary'] = f"{result['method']} {result['path']}"
                
                # Track session
                session_id = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}"
                self.http_sessions[session_id].append(result)
                
            elif packet.haslayer(HTTPResponse):
                http = packet[HTTPResponse]
                result['type'] = 'response'
                result['status_code'] = http.Status_Code.decode('utf-8', errors='replace') if hasattr(http, 'Status_Code') else '???'
                result['reason'] = http.Reason_Phrase.decode('utf-8', errors='replace') if hasattr(http, 'Reason_Phrase') else ''
                result['version'] = http.Http_Version.decode('utf-8', errors='replace') if hasattr(http, 'Http_Version') else 'HTTP/1.1'
                result['summary'] = f"HTTP {result['status_code']} {result['reason']}"
                
                # Track session
                session_id = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}"  # Reverse for response
                self.http_sessions[session_id].append(result)
                
        except Exception as e:
            result['summary'] = f"HTTP (parse error: {e})"
        
        return result
    
    def _analyze_https(self, packet_data) -> Dict:
        """Analyze HTTPS traffic (limited due to encryption)."""
        return {
            'protocol': 'HTTPS',
            'type': 'encrypted',
            'summary': 'Encrypted HTTPS traffic',
            'note': 'Content encrypted - cannot analyze payload'
        }
    
    def _analyze_ftp(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze FTP traffic."""
        result = {
            'protocol': 'FTP',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode('utf-8', errors='replace').strip()
                
                # FTP commands (client to server)
                ftp_commands = ['USER', 'PASS', 'LIST', 'RETR', 'STOR', 'DELE', 'CWD', 'PWD', 'QUIT', 'SYST', 'TYPE', 'PASV', 'PORT']
                # FTP responses (server to client)
                ftp_responses = ['220', '230', '331', '530', '150', '226', '250', '257', '200', '221']
                
                parts = payload.split()
                if parts:
                    cmd = parts[0].upper()
                    
                    if cmd in ftp_commands:
                        result['type'] = 'request'
                        result['command'] = cmd
                        result['args'] = ' '.join(parts[1:]) if len(parts) > 1 else ''
                        result['summary'] = f"FTP CMD: {cmd} {result['args']}"[:50]
                        
                        # Mask password
                        if cmd == 'PASS':
                            result['summary'] = 'FTP CMD: PASS ********'
                            
                    elif cmd[:3] in ftp_responses:
                        result['type'] = 'response'
                        result['code'] = cmd[:3]
                        result['message'] = payload
                        result['summary'] = f"FTP RESP: {cmd[:3]}"
                    else:
                        result['summary'] = f"FTP: {payload[:40]}"
                        
        except Exception as e:
            result['summary'] = f"FTP (parse error)"
        
        return result
    
    def _analyze_ssh(self, packet, src_ip, src_port, dst_ip, dst_port) -> Dict:
        """Analyze SSH traffic."""
        result = {
            'protocol': 'SSH',
            'type': 'encrypted',
            'summary': 'SSH connection'
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load
                
                # Check for SSH banner
                if b'SSH-' in payload:
                    banner = payload.split(b'\r\n')[0].decode('utf-8', errors='replace')
                    result['type'] = 'banner'
                    result['banner'] = banner
                    result['summary'] = banner
                else:
                    result['summary'] = f"SSH data ({len(payload)} bytes)"
                    
        except Exception as e:
            result['summary'] = "SSH traffic"
        
        return result
    
    def _analyze_smtp(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze SMTP traffic."""
        result = {
            'protocol': 'SMTP',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode('utf-8', errors='replace').strip()
                
                smtp_commands = ['HELO', 'EHLO', 'MAIL FROM', 'RCPT TO', 'DATA', 'QUIT', 'AUTH', 'STARTTLS']
                smtp_responses = ['220', '250', '354', '221', '550', '535', '334']
                
                upper_payload = payload.upper()
                
                # Check for commands
                for cmd in smtp_commands:
                    if upper_payload.startswith(cmd):
                        result['type'] = 'request'
                        result['command'] = cmd
                        result['data'] = payload
                        result['summary'] = f"SMTP CMD: {payload[:40]}"
                        break
                else:
                    # Check for response codes
                    code = payload[:3]
                    if code in smtp_responses:
                        result['type'] = 'response'
                        result['code'] = code
                        result['message'] = payload
                        result['summary'] = f"SMTP RESP: {code}"
                    else:
                        result['summary'] = f"SMTP: {payload[:40]}"
                        
        except Exception as e:
            result['summary'] = "SMTP traffic"
        
        return result
    
    def _analyze_pop3(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze POP3 traffic."""
        result = {
            'protocol': 'POP3',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode('utf-8', errors='replace').strip()
                
                pop3_commands = ['USER', 'PASS', 'LIST', 'RETR', 'DELE', 'QUIT', 'STAT', 'NOOP', 'RSET', 'TOP', 'UIDL']
                
                parts = payload.split()
                if parts:
                    cmd = parts[0].upper()
                    if cmd in pop3_commands:
                        result['type'] = 'request'
                        result['command'] = cmd
                        result['summary'] = f"POP3 CMD: {cmd}"
                        if cmd == 'PASS':
                            result['summary'] = 'POP3 CMD: PASS ********'
                    elif payload.startswith('+OK') or payload.startswith('-ERR'):
                        result['type'] = 'response'
                        result['status'] = 'OK' if payload.startswith('+OK') else 'ERR'
                        result['summary'] = f"POP3 RESP: {result['status']}"
                    else:
                        result['summary'] = f"POP3: {payload[:30]}"
                        
        except Exception as e:
            result['summary'] = "POP3 traffic"
        
        return result
    
    def _analyze_imap(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze IMAP traffic."""
        result = {
            'protocol': 'IMAP',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load.decode('utf-8', errors='replace').strip()
                
                imap_commands = ['LOGIN', 'SELECT', 'FETCH', 'STORE', 'SEARCH', 'LIST', 'STATUS', 'CAPABILITY', 'LOGOUT']
                
                parts = payload.split()
                if len(parts) >= 2:
                    tag = parts[0]
                    cmd = parts[1].upper()
                    if cmd in imap_commands:
                        result['type'] = 'request'
                        result['tag'] = tag
                        result['command'] = cmd
                        result['summary'] = f"IMAP: {tag} {cmd}"
                    elif parts[1].startswith('OK') or parts[1].startswith('NO') or parts[1].startswith('BAD'):
                        result['type'] = 'response'
                        result['tag'] = tag
                        result['status'] = parts[1]
                        result['summary'] = f"IMAP RESP: {tag} {parts[1]}"
                    else:
                        result['summary'] = f"IMAP: {payload[:30]}"
                        
        except Exception as e:
            result['summary'] = "IMAP traffic"
        
        return result
    
    def _analyze_dns(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze DNS traffic."""
        result = {
            'protocol': 'DNS',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(DNS):
                dns = packet[DNS]
                
                if dns.qr == 0:  # Query
                    result['type'] = 'query'
                    queries = []
                    if dns.haslayer(DNSQR):
                        for i in range(dns.qdcount):
                            qname = dns[DNSQR][i].qname.decode('utf-8', errors='replace') if hasattr(dns[DNSQR][i].qname, 'decode') else str(dns[DNSQR][i].qname)
                            qtype = dns[DNSQR][i].qtype
                            queries.append({'name': qname, 'type': qtype})
                    result['queries'] = queries
                    result['summary'] = f"DNS Query: {queries[0]['name'] if queries else 'unknown'}"
                    
                else:  # Response
                    result['type'] = 'response'
                    result['rcode'] = dns.rcode
                    result['ancount'] = dns.ancount
                    
                    answers = []
                    if dns.haslayer(DNSRR):
                        for i in range(dns.ancount):
                            rr = dns[DNSRR][i]
                            rname = rr.rrname.decode('utf-8', errors='replace') if hasattr(rr.rrname, 'decode') else str(rr.rrname)
                            answers.append({
                                'name': rname,
                                'type': rr.type,
                                'data': str(rr.rdata)
                            })
                    result['answers'] = answers
                    result['summary'] = f"DNS Response: {len(answers)} answers"
                    
        except Exception as e:
            result['summary'] = f"DNS (parse error: {e})"
        
        return result
    
    def _analyze_ldap(self, packet, src_ip, src_port, dst_ip, dst_port) -> Dict:
        """Analyze LDAP/Active Directory traffic."""
        result = {
            'protocol': 'LDAP',
            'type': 'unknown',
            'summary': 'LDAP/AD traffic'
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load
                
                # LDAP message type detection (simplified)
                if len(payload) > 14:
                    # Check for common LDAP patterns
                    if b'bindRequest' in payload or b'\x60' in payload[:20]:
                        result['type'] = 'bind_request'
                        result['summary'] = 'LDAP Bind Request'
                    elif b'bindResponse' in payload or b'\x61' in payload[:20]:
                        result['type'] = 'bind_response'
                        result['summary'] = 'LDAP Bind Response'
                    elif b'searchRequest' in payload or b'\x63' in payload[:20]:
                        result['type'] = 'search_request'
                        result['summary'] = 'LDAP Search Request'
                    elif b'searchResEntry' in payload or b'\x64' in payload[:20]:
                        result['type'] = 'search_response'
                        result['summary'] = 'LDAP Search Response'
                    else:
                        result['summary'] = f"LDAP data ({len(payload)} bytes)"
                        
        except Exception as e:
            result['summary'] = "LDAP/AD traffic"
        
        return result
    
    def _analyze_snmp(self, packet, src_ip, src_port, dst_ip, dst_port) -> Optional[Dict]:
        """Analyze SNMP traffic."""
        result = {
            'protocol': 'SNMP',
            'type': 'unknown',
            'summary': ''
        }
        
        try:
            if packet.haslayer(SNMP):
                snmp = packet[SNMP]
                result['version'] = snmp.version if hasattr(snmp, 'version') else 'unknown'
                
                pdu_types = {
                    0: 'GetRequest',
                    1: 'GetNextRequest',
                    2: 'GetResponse',
                    3: 'SetRequest',
                    4: 'Trap',
                    5: 'GetBulkRequest',
                    6: 'InformRequest',
                    7: 'SNMPv2-Trap',
                    8: 'Report'
                }
                
                pdu_type = getattr(snmp, 'PDU', None)
                if pdu_type:
                    result['pdu_type'] = pdu_types.get(pdu_type, f'Unknown({pdu_type})')
                    result['summary'] = f"SNMP {result['pdu_type']}"
                else:
                    result['summary'] = 'SNMP message'
                    
        except Exception as e:
            result['summary'] = "SNMP traffic"
        
        return result
    
    def _analyze_telnet(self, packet, src_ip, src_port, dst_ip, dst_port) -> Dict:
        """Analyze Telnet traffic."""
        result = {
            'protocol': 'Telnet',
            'type': 'data',
            'summary': 'Telnet data'
        }
        
        try:
            if packet.haslayer(Raw):
                payload = packet[Raw].load
                
                # Look for Telnet commands (IAC = 0xFF)
                if b'\xff' in payload:
                    result['type'] = 'command'
                    result['summary'] = 'Telnet command sequence'
                else:
                    # Try to decode as text
                    text = payload.decode('utf-8', errors='replace').strip()
                    result['data'] = text
                    result['summary'] = f"Telnet: {text[:30]}"
                    
        except Exception as e:
            result['summary'] = "Telnet traffic"
        
        return result
    
    def get_top_sessions(self, protocol: str, limit: int = 10) -> List[Dict]:
        """Get top sessions for a protocol."""
        sessions_map = {
            'HTTP': self.http_sessions,
            'FTP': self.ftp_sessions,
            'SSH': self.ssh_sessions,
            'SMTP': self.smtp_sessions,
            'POP3': self.pop3_sessions,
            'IMAP': self.imap_sessions,
            'DNS': self.dns_queries,
            'LDAP': self.ldap_sessions,
            'SNMP': self.snmp_sessions,
            'Telnet': self.telnet_sessions,
        }
        
        protocol_sessions = sessions_map.get(protocol, {})
        
        # Sort by activity (number of messages)
        sorted_sessions = sorted(
            protocol_sessions.items(),
            key=lambda x: len(x[1]),
            reverse=True
        )[:limit]
        
        result = []
        for session_id, messages in sorted_sessions:
            result.append({
                'session_id': session_id,
                'message_count': len(messages),
                'messages': messages[-10:]  # Last 10 messages
            })
        
        return result
    
    def clear_sessions(self):
        """Clear all session data."""
        self.sessions.clear()
        self.http_sessions.clear()
        self.ftp_sessions.clear()
        self.ssh_sessions.clear()
        self.smtp_sessions.clear()
        self.pop3_sessions.clear()
        self.imap_sessions.clear()
        self.dns_queries.clear()
        self.ldap_sessions.clear()
        self.snmp_sessions.clear()
        self.telnet_sessions.clear()
