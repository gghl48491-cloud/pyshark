# Wireshark Clone v2.0 - Feature Summary

## Novo u Verziji 2.0

### 1. Tabbed Interface (4 Tab-a)

Aplikacija sada ima 4 tab-a na vrhu prozora:

#### Tab 1: 📊 Packet Capture
- Klasični Wireshark layout s 3 panela
- Real-time prikaz paketa
- Filter bar s 30+ preset filtera

#### Tab 2: 🔍 Protocol Analyzer
- Prikaz requestova i responsa za protokole
- Lista aktivnih sesija po protokolu
- Detalji komunikacije

#### Tab 3: ⚠️ ARP Spoofer
- ARP spoofing alat
- Network scanner
- ARP monitoring i detekcija

#### Tab 4: 📈 Statistics
- Real-time statistika protokola
- Brojači i postoci

---

## Protokoli (20+)

### Top 10 Najpopularnijih Protokola

| # | Protokol | Port | Boja | Opis |
|---|----------|------|------|------|
| 1 | HTTP | 80 | Pink (#E91E63) | Web zahtjevi |
| 2 | HTTPS | 443 | Dark Pink (#AD1457) | Enkriptirani web |
| 3 | FTP | 21 | Brown (#795548) | Prijenos datoteka |
| 4 | SSH | 22 | Cyan (#00BCD4) | Sigurna ljuska |
| 5 | SMTP | 25/587 | Indigo (#3F51B5) | Email slanje |
| 6 | POP3 | 110 | Deep Purple (#673AB7) | Email preuzimanje |
| 7 | IMAP | 143/993 | Purple (#9C27B0) | Email pristup |
| 8 | DNS | 53 | Teal (#009688) | DNS upiti |
| 9 | LDAP | 389/636 | Blue Grey (#607D8B) | Active Directory |
| 10 | Telnet | 23 | Deep Orange (#FF5722) | Udaljeni pristup |

### Dodatni Protokoli

| Protokol | Port | Boja |
|----------|------|------|
| DHCP | 67/68 | Light Green (#8BC34A) |
| SNMP | 161/162 | Lime (#CDDC39) |
| SMB | 445 | Orange (#FF9800) |
| MySQL | 3306 | Orange (#FF9800) |
| PostgreSQL | 5432 | Green (#4CAF50) |
| RDP | 3389 | Blue (#2196F3) |
| VNC | 5900 | Red (#F44336) |

---

## Filteri (30+ Preseta)

### Protokol Filteri
```
ip, tcp, udp, icmp, arp
http, https, ftp, ssh, telnet
smtp, pop3, imap, dns, dhcp
ldap, snmp
```

### Port Filteri
```
port 80      # HTTP
port 443     # HTTPS
port 22      # SSH
port 21      # FTP
port 25      # SMTP
port 53      # DNS
port 110     # POP3
port 143     # IMAP
port 389     # LDAP
port 161     # SNMP
port 23      # Telnet
```

### IP Filteri
```
src host 192.168.1.1
dst host 192.168.1.1
host 192.168.1.1
```

### Kombinirani Filteri
```
tcp port 80 and src host 192.168
udp port 53
not arp
```

---

## Protocol Analyzer - Request/Response

### HTTP
- **Request**: Method, Path, Host, User-Agent
- **Response**: Status Code, Reason Phrase
- **Primjer**: `GET /index.html HTTP/1.1`

### FTP
- **Commands**: USER, PASS, LIST, RETR, STOR, CWD, QUIT
- **Responses**: 220, 230, 331, 530, etc.
- **Primjer**: `FTP CMD: USER anonymous`

### SSH
- Banner detection
- Session tracking
- **Primjer**: `SSH-2.0-OpenSSH_8.2`

### SMTP
- **Commands**: HELO, EHLO, MAIL FROM, RCPT TO, DATA
- **Responses**: 220, 250, 354, etc.
- **Primjer**: `SMTP CMD: MAIL FROM:<user@example.com>`

### POP3
- **Commands**: USER, PASS, LIST, RETR, DELE, QUIT
- **Responses**: +OK, -ERR
- **Primjer**: `POP3 CMD: RETR 1`

### IMAP
- **Commands**: LOGIN, SELECT, FETCH, SEARCH
- **Responses**: OK, NO, BAD
- **Primjer**: `IMAP: a001 LOGIN user pass`

### DNS
- **Query**: Query name, Query type
- **Response**: Answer count, Answers
- **Primjer**: `DNS Query: www.example.com`

### LDAP/Active Directory
- Bind Request/Response
- Search Request/Response
- **Primjer**: `LDAP Bind Request`

### SNMP
- GetRequest, GetNextRequest, GetResponse
- Trap messages
- **Primjer**: `SNMP GetRequest`

### Telnet
- Command sequences
- Data transmission
- **Primjer**: `Telnet: login:`

---

## ARP Spoofer Alati

### 1. ARP Spoofing
- **Target IP**: IP adresa žrtve
- **Gateway IP**: IP adresa gatewaya
- **Restore on stop**: Automatsko vraćanje ARP tablica

### 2. Network Scanner
- **Range**: npr. `192.168.1.0/24`
- **Output**: Lista IP i MAC adresa
- **Action**: "Set as Target" dugme

### 3. ARP Monitor
- Praćenje ARP prometa
- Detekcija ARP spoofing napada
- Alert pri detekciji

---

## GUI Layout

```
┌─────────────────────────────────────────────────────────────────────┐
│ [📊 Packet Capture] [🔍 Protocol Analyzer] [⚠️ ARP Spoofer] [📈 Statistics] │  ← Tabs
├─────────────────────────────────────────────────────────────────────┤
│ Interface: [eth0 ▼] [▶ Start] [⏹ Stop] [↻ Restart] Filter: [http ▼] [Apply] │  ← Toolbar
├─────────────────────────────────────────────────────────────────────┤
│                                                                     │
│                         TAB CONTENT                                 │
│                                                                     │
├─────────────────────────────────────────────────────────────────────┤
│ Ready │ Packets: 1523 │ Displayed: 1523                              │  ← Status Bar
└─────────────────────────────────────────────────────────────────────┘
```

---

## Komande za Instalaciju

```bash
# 1. Instalacija sistemskih paketa (Ubuntu/Debian)
sudo apt update
sudo apt install python3 python3-pip libpcap-dev tcpdump

# 2. Instalacija Python paketa
pip3 install PyQt6 scapy psutil

# 3. Postavljanje dozvola
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)

# 4. Pokretanje
python3 main.py
```

---

## Datoteke Projekta

```
wireshark_clone/
├── main.py                          # Glavni ulaz
├── requirements.txt                 # Ovisnosti
├── setup.sh                         # Setup skripta
├── test_installation.py             # Test
├── README.md                        # Dokumentacija
├── FEATURES_v2.md                   # Ovaj fajl
│
├── gui/
│   ├── main_window.py              # Glavni prozor s tabovima
│   ├── packet_table.py             # Tabela paketa (20+ boja)
│   ├── packet_details.py           # Detalji paketa
│   └── hex_viewer.py               # Hex pregled
│
├── capture/
│   ├── sniffer.py                  # Sniffer (20+ protokola)
│   ├── parser.py                   # Parser
│   ├── arp_spoofer.py              # ARP spoofing alati
│   └── protocol_analyzer.py        # Protocol analyzer
│
├── utils/
│   └── helpers.py                  # Pomoćne funkcije
│
└── resources/
    ├── mockup.png                  # GUI mockup
    └── icon.png                    # Ikona
```

---

## Korištenje

### Osnovno hvatanje paketa
1. Odaberi interface
2. Klikni "Start"
3. Gledaj pakete u real-time
4. Klikni na paket za detalje

### Filtriranje
1. Odaberi filter iz dropdowna (30+ opcija)
2. Klikni "Apply"
3. Samo filtrirani paketi se prikazuju

### Protocol Analyzer
1. Pređi na "Protocol Analyzer" tab
2. Odaberi protokol (HTTP, FTP, SSH...)
3. Vidi requestove i responseove

### ARP Spoofer
1. Pređi na "ARP Spoofer" tab
2. Unesi Target IP i Gateway IP
3. Klikni "Start Spoofing"
4. Klikni "Stop" za zaustavljanje

### Network Scanner
1. Unesi network range (192.168.1.0/24)
2. Klikni "Scan Network"
3. Vidi pronađene hostove
4. Klikni "Set as Target" za odabir

---

## Sigurnosne Napomene

⚠️ **VAŽNO:**
- ARP spoofing koristiti SAMO na vlastitim mrežama
- Neovlašteno nadgledanje mreže može biti nezakonito
- PCAP datoteke mogu sadržavati osjetljive podatke
- Alat je namijenjen edukaciji i testiranju

---

## Verzije

### v2.0 (Trenutna)
- ✅ 4 taba (Capture, Protocol Analyzer, ARP Spoofer, Statistics)
- ✅ 20+ protokola s bojama
- ✅ 30+ preset filtera
- ✅ Request/Response analiza
- ✅ ARP spoofing alati
- ✅ Network scanner
- ✅ ARP monitoring

### v1.0 (Prethodna)
- Osnovno hvatanje paketa
- 3 panela
- Osnovni protokoli
- Osnovni filteri
