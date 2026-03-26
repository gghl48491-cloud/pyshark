"""
Helper Utilities Module
Common utility functions for the packet analyzer.
"""

from typing import Optional
from datetime import datetime


def format_bytes(size: int, decimals: int = 2) -> str:
    """
    Format byte size to human-readable string.
    
    Args:
        size: Size in bytes
        decimals: Number of decimal places
        
    Returns:
        Formatted string (e.g., "1.50 KB")
    """
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if size < 1024.0:
            return f"{size:.{decimals}f} {unit}"
        size /= 1024.0
    return f"{size:.{decimals}f} PB"


def format_timestamp(timestamp: float, format_str: str = '%H:%M:%S.%f') -> str:
    """
    Format timestamp to string.
    
    Args:
        timestamp: Unix timestamp
        format_str: Datetime format string
        
    Returns:
        Formatted time string
    """
    dt = datetime.fromtimestamp(timestamp)
    return dt.strftime(format_str)[:-3]  # Remove last 3 digits of microseconds


def get_protocol_color(protocol: str) -> str:
    """
    Get color code for protocol (for terminal or HTML).
    
    Args:
        protocol: Protocol name
        
    Returns:
        Color hex code
    """
    colors = {
        'TCP': '#4CAF50',
        'UDP': '#2196F3',
        'ICMP': '#FF9800',
        'ARP': '#9C27B0',
        'HTTP': '#E91E63',
        'HTTPS': '#AD1457',
        'DNS': '#00BCD4',
        'DHCP': '#795548',
        'IP': '#607D8B',
        'IPv6': '#455A64',
    }
    return colors.get(protocol.upper(), '#9E9E9E')


def hex_dump(data: bytes, bytes_per_line: int = 16) -> str:
    """
    Generate hex dump string from bytes.
    
    Args:
        data: Raw bytes
        bytes_per_line: Number of bytes per line
        
    Returns:
        Formatted hex dump string
    """
    lines = []
    
    for i in range(0, len(data), bytes_per_line):
        chunk = data[i:i + bytes_per_line]
        
        # Offset
        offset = f"{i:08x}"
        
        # Hex bytes
        hex_bytes = ' '.join(f"{b:02x}" for b in chunk)
        hex_bytes = hex_bytes.ljust(bytes_per_line * 3 - 1)
        
        # ASCII representation
        ascii_chars = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
        
        lines.append(f"{offset}  {hex_bytes}  |{ascii_chars}|")
    
    return '\n'.join(lines)


def parse_filter_expression(filter_text: str) -> dict:
    """
    Parse a filter expression into components.
    
    Args:
        filter_text: Filter string (e.g., "tcp port 80")
        
    Returns:
        Dictionary with filter components
    """
    filter_parts = filter_text.lower().split()
    result = {
        'protocol': None,
        'port': None,
        'ip': None,
        'text': None
    }
    
    i = 0
    while i < len(filter_parts):
        part = filter_parts[i]
        
        # Protocol
        if part in ['tcp', 'udp', 'icmp', 'arp', 'http', 'https', 'dns', 'dhcp', 'ip']:
            result['protocol'] = part
        
        # Port
        elif part == 'port' and i + 1 < len(filter_parts):
            try:
                result['port'] = int(filter_parts[i + 1])
                i += 1
            except ValueError:
                pass
        
        # IP address
        elif part.startswith('ip.'):
            result['ip'] = part.split('.')[1] if '.' in part else None
        
        # Generic text
        else:
            result['text'] = part
        
        i += 1
    
    return result


def get_well_known_port_name(port: int) -> Optional[str]:
    """
    Get service name for well-known port.
    
    Args:
        port: Port number
        
    Returns:
        Service name or None
    """
    well_known = {
        20: 'FTP-DATA',
        21: 'FTP',
        22: 'SSH',
        23: 'TELNET',
        25: 'SMTP',
        53: 'DNS',
        67: 'DHCP-SERVER',
        68: 'DHCP-CLIENT',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        8080: 'HTTP-ALT',
    }
    return well_known.get(port)


def truncate_string(text: str, max_length: int = 50, suffix: str = '...') -> str:
    """
    Truncate string to maximum length.
    
    Args:
        text: Input string
        max_length: Maximum length
        suffix: Suffix to add if truncated
        
    Returns:
        Truncated string
    """
    if len(text) <= max_length:
        return text
    return text[:max_length - len(suffix)] + suffix
