# Wireshark Clone - Python Packet Analyzer v2.0

A desktop GUI application for Linux that clones Wireshark's functionality and appearance, built with Python, PyQt6, and Scapy.

![Wireshark Clone](resources/mockup.png)

## Features

### Core Features
- **Real-time Packet Capture**: Capture network packets from any interface
- **Protocol Analysis**: Parse 20+ protocols including HTTP, FTP, SSH, SMTP, DNS, LDAP, SNMP, Telnet
- **Three-Panel Layout**: Wireshark-style interface with packet list, details, and hex view
- **Advanced Filtering**: 30+ preset filters with custom filter support
- **PCAP Support**: Save and load capture files
- **Dark Theme**: Modern dark UI with protocol color coding
- **High Performance**: Threaded capture for responsive UI

### New in v2.0
- **Tabbed Interface**: 4 tabs for different functionalities
- **Protocol Analyzer Tab**: View requests and responses for top protocols
- **ARP Spoofer Tab**: Network testing tools including ARP spoofing
- **Statistics Tab**: Real-time protocol statistics
- **Extended Protocol Support**: 20+ protocols with detailed parsing

## Screenshots

### Tab 1: Packet Capture
The classic three-panel Wireshark layout:
- **Packet List**: Shows captured packets with columns - No., Time, Source, Destination, Protocol, Length, Info
- **Packet Details**: Hierarchical tree view of protocol layers
- **Hex Viewer**: Hex dump with offset, hex bytes, and ASCII representation

### Tab 2: Protocol Analyzer
View requests and responses for protocols:
- HTTP/HTTPS requests and responses
- FTP commands and responses
- SSH sessions
- SMTP, POP3, IMAP email protocols
- DNS queries and responses
- LDAP/Active Directory
- SNMP messages
- Telnet sessions

### Tab 3: ARP Spoofer
Network testing tools:
- ARP spoofing attack simulation
- Network scanner (discover hosts)
- ARP monitoring and spoofing detection
- Automatic ARP table restoration

### Tab 4: Statistics
Real-time protocol statistics with counts and percentages.

## Requirements

- Linux operating system (Ubuntu, Debian, Fedora, Arch, etc.)
- Python 3.8 or higher
- Root privileges or appropriate capabilities for packet capture

## Installation

### Quick Install (Automated)

```bash
cd wireshark_clone
chmod +x setup.sh
./setup.sh
```

### Manual Installation

#### Step 1: Install Python

```bash
# Ubuntu/Debian
sudo apt update
sudo apt install python3 python3-pip

# Fedora
sudo dnf install python3 python3-pip

# Arch Linux
sudo pacman -S python python-pip
```

#### Step 2: Install System Dependencies

```bash
# Ubuntu/Debian
sudo apt install libpcap-dev tcpdump

# Fedora
sudo dnf install libpcap-devel tcpdump

# Arch Linux
sudo pacman -S libpcap tcpdump
```

#### Step 3: Install Python Dependencies

```bash
cd wireshark_clone
pip3 install -r requirements.txt
```

**Sadržaj `requirements.txt`:**
```
PyQt6>=6.4.0
scapy>=2.5.0
psutil>=5.9.0
```

#### Step 4: Set Capabilities (Recommended)

```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
```

## Usage

### Running the Application

```bash
# Test installation
python3 test_installation.py

# Run application
python3 main.py

# With sudo (if capabilities not set)
sudo python3 main.py
```

### Tab 1: Packet Capture

1. **Select Interface**: Choose network interface from dropdown
2. **Start Capture**: Click "Start" button or press Ctrl+E
3. **Stop Capture**: Click "Stop" button or press Ctrl+R
4. **Apply Filter**: Select from dropdown or type custom filter
5. **View Details**: Click on a packet to see protocol details

### Tab 2: Protocol Analyzer

1. Select a protocol from the list (HTTP, FTP, SSH, SMTP, etc.)
2. View active sessions for that protocol
3. See request/response details in the text area
4. Track protocol-specific information

### Tab 3: ARP Spoofer

**⚠️ WARNING: Use only on networks you own or have permission to test!**

1. **Enter Target IP**: IP address of the target machine
2. **Enter Gateway IP**: IP address of the network gateway
3. **Click "Start Spoofing"**: Begin ARP spoofing
4. **Click "Stop"**: Stop and restore ARP tables

**Network Scanner:**
1. Enter network range (e.g., `192.168.1.0/24`)
2. Click "Scan Network"
3. View discovered hosts
4. Click "Set as Target" to use a discovered host

**ARP Monitor:**
1. Click "Start Monitoring" to watch for ARP spoofing attacks
2. Alerts will appear if spoofing is detected

### Tab 4: Statistics

View real-time statistics showing packet counts per protocol with percentages.

## Supported Protocols

### Transport Layer
- TCP
- UDP
- ICMP / ICMPv6

### Link Layer
- Ethernet
- ARP

### Application Layer (Top 10+)
| Protocol | Port | Description |
|----------|------|-------------|
| HTTP | 80 | Web traffic |
| HTTPS | 443 | Encrypted web |
| FTP | 21 | File transfer |
| SSH | 22 | Secure shell |
| Telnet | 23 | Remote terminal |
| SMTP | 25/587 | Email sending |
| POP3 | 110 | Email retrieval |
| IMAP | 143/993 | Email access |
| DNS | 53 | Domain name resolution |
| DHCP | 67/68 | IP configuration |
| LDAP | 389/636 | Directory services |
| SNMP | 161/162 | Network management |
| SMB | 445 | File sharing |
| MySQL | 3306 | Database |
| PostgreSQL | 5432 | Database |
| RDP | 3389 | Remote desktop |
| VNC | 5900 | Remote desktop |

## Filter Syntax

### Quick Filters (Dropdown)
Select from 30+ preset filters:
- `ip` - All IP traffic
- `tcp`, `udp`, `icmp` - Transport protocols
- `http`, `https`, `ftp`, `ssh`, `smtp` - Application protocols
- `port 80`, `port 443`, `port 22` - Port filters
- `src host 192.168.1.1` - Source IP filter
- `dst host 192.168.1.1` - Destination IP filter

### Custom Filters
```
tcp port 80 and src host 192.168.1.1
udp port 53
not arp
host 192.168.1.1 and port 80
```

## Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| Ctrl+E | Start capture |
| Ctrl+R | Stop capture |
| Ctrl+O | Open file |
| Ctrl+S | Save file |
| Ctrl+Q | Quit |

## Protocol Colors

| Protocol | Color |
|----------|-------|
| TCP | Green (#4CAF50) |
| UDP | Blue (#2196F3) |
| ICMP | Orange (#FF9800) |
| ARP | Purple (#9C27B0) |
| HTTP | Pink (#E91E63) |
| HTTPS | Dark Pink (#AD1457) |
| FTP | Brown (#795548) |
| SSH | Cyan (#00BCD4) |
| SMTP | Indigo (#3F51B5) |
| DNS | Teal (#009688) |
| LDAP | Blue Grey (#607D8B) |
| SNMP | Lime (#CDDC39) |

## Project Structure

```
wireshark_clone/
│
├── main.py                      # Application entry point
├── requirements.txt             # Python dependencies
├── setup.sh                     # Automated setup script
├── test_installation.py         # Installation test
├── README.md                    # Documentation
├── LICENSE                      # MIT license
│
├── gui/                         # GUI components
│   ├── __init__.py
│   ├── main_window.py          # Main window with tabs
│   ├── packet_table.py         # Packet list table
│   ├── packet_details.py       # Protocol details tree
│   └── hex_viewer.py           # Hex dump viewer
│
├── capture/                     # Packet capture logic
│   ├── __init__.py
│   ├── sniffer.py              # Scapy packet capture
│   ├── parser.py               # Packet parsing
│   ├── arp_spoofer.py          # ARP spoofing tools
│   └── protocol_analyzer.py    # Protocol analysis
│
├── utils/                       # Utility functions
│   ├── __init__.py
│   └── helpers.py              # Helper functions
│
└── resources/                   # Assets
    ├── mockup.png              # GUI mockup
    └── icon.png                # Application icon
```

## Troubleshooting

### Permission Denied Error
```bash
# Option 1: Run with sudo
sudo python3 main.py

# Option 2: Set capabilities
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
```

### Scapy Not Found
```bash
pip3 install scapy
```

### Interface Not Listed
```bash
# List available interfaces
python3 -c "from scapy.all import get_if_list; print(get_if_list())"
```

### GUI Not Displaying
```bash
# Install Qt platform plugins
sudo apt install qtbase5-dev
```

## Security Considerations

⚠️ **Important Warnings:**

1. **Packet Capture**: This tool captures network traffic which may contain sensitive data
2. **ARP Spoofing**: Only use on networks you own or have explicit permission to test
3. **Legal Compliance**: Unauthorized network monitoring may be illegal in your jurisdiction
4. **Data Storage**: PCAP files may contain passwords and sensitive information

## Performance Tips

1. **Limit Packet Count**: Application limits to 10,000 packets by default
2. **Use Filters**: Apply display filters to reduce visible packets
3. **Close Unnecessary Apps**: Free up RAM for large captures
4. **Use SSD**: For saving large pcap files

## Contributing

Contributions are welcome! Areas for improvement:

- Additional protocol support
- Stream following (TCP/UDP streams)
- Advanced filtering (BPF syntax)
- Graphs and statistics
- Export to other formats

## License

MIT License - See LICENSE file for details

## Acknowledgments

- Inspired by Wireshark - The world's foremost network protocol analyzer
- Built with PyQt6 and Scapy
- Thanks to the open-source community

## Version History

### v2.0 (Current)
- Added tabbed interface
- Added Protocol Analyzer tab
- Added ARP Spoofer tab with network scanner
- Added Statistics tab
- Extended protocol support to 20+ protocols
- Added advanced filtering with 30+ presets
- Added request/response tracking

### v1.0
- Initial release
- Basic packet capture
- Three-panel layout
- Basic protocol support

## Support

For issues and feature requests, please create an issue on the project repository.
