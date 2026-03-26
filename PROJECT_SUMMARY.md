# Wireshark Clone - Project Summary

## Pregled Projekta

Kompletna **Python GUI aplikacija za analizu mrežnog prometa** koja klonira Wireshark, implementirana s PyQt6 i Scapy.

---

## Struktura Projekta

```
wireshark_clone/
│
├── main.py                      # Ulazna točka aplikacije
├── requirements.txt             # Python ovisnosti
├── setup.sh                     # Setup skripta za Linux
├── test_installation.py         # Test instalacije
├── README.md                    # Dokumentacija
├── LICENSE                      # MIT licenca
├── .gitignore                   # Git ignore pravila
│
├── gui/                         # GUI komponente
│   ├── __init__.py
│   ├── main_window.py          # Glavni prozor s toolbarom
│   ├── packet_table.py         # Tabela paketa (gornji panel)
│   ├── packet_details.py       # Detalji paketa (srednji panel)
│   └── hex_viewer.py           # Hex pregled (donji panel)
│
├── capture/                     # Logika za hvatanje paketa
│   ├── __init__.py
│   ├── sniffer.py              # Scapy hvatanje paketa
│   └── parser.py               # Parsiranje paketa
│
├── utils/                       # Pomoćne funkcije
│   ├── __init__.py
│   └── helpers.py              # Helper funkcije
│
└── resources/                   # Resursi
    ├── mockup.png              # GUI mockup
    └── icon.png                # Ikona aplikacije
```

---

## Kompletna Lista Datoteka

### Glavne datoteke

| Datoteka | Opis |
|----------|------|
| `main.py` | Glavna ulazna točka aplikacije |
| `requirements.txt` | Python paketi za instalaciju |
| `setup.sh` | Automatska setup skripta |
| `test_installation.py` | Testiranje instalacije |
| `README.md` | Detaljna dokumentacija |
| `LICENSE` | MIT licenca |

### GUI moduli (`gui/`)

| Datoteka | Opis | Ključne funkcionalnosti |
|----------|------|------------------------|
| `main_window.py` | Glavni prozor | Toolbar, meni, tri-panel layout, filteri |
| `packet_table.py` | Tabela paketa | Real-time prikaz, sortiranje, selekcija, boje protokola |
| `packet_details.py` | Detalji paketa | Tree view hijerarhije protokola |
| `hex_viewer.py` | Hex pregled | Offset, hex bytes, ASCII prikaz |

### Capture moduli (`capture/`)

| Datoteka | Opis | Ključne funkcionalnosti |
|----------|------|------------------------|
| `sniffer.py` | Sniffer | Threading, real-time capture, pcap save/load |
| `parser.py` | Parser | Parsiranje Ethernet, IP, TCP, UDP, ICMP, HTTP |

### Utils moduli (`utils/`)

| Datoteka | Opis |
|----------|------|
| `helpers.py` | Formatiranje, filteri, utility funkcije |

---

## Instalacija na Linuxu

### Korak 1: Instalacija Python-a

```bash
# Provjera Python verzije
python3 --version  # Treba biti 3.8+

# Instalacija (ako nije instaliran)
# Ubuntu/Debian:
sudo apt update
sudo apt install python3 python3-pip

# Fedora:
sudo dnf install python3 python3-pip

# Arch:
sudo pacman -S python python-pip
```

### Korak 2: Instalacija sistemskih ovisnosti

```bash
# Ubuntu/Debian:
sudo apt install libpcap-dev tcpdump

# Fedora:
sudo dnf install libpcap-devel tcpdump

# Arch:
sudo pacman -S libpcap tcpdump
```

### Korak 3: Instalacija Python paketa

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

### Korak 4: Postavljanje dozvola (opcionalno)

```bash
# Opcija A: Postavi capabilities (preporučeno)
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)

# Opcija B: Pokreni sa sudo
sudo python3 main.py
```

### Automatska instalacija (setup.sh)

```bash
chmod +x setup.sh
./setup.sh
```

---

## Pokretanje Aplikacije

```bash
# Testiranje instalacije
python3 test_installation.py

# Pokretanje aplikacije
python3 main.py

# Sa sudo (ako nisu postavljene capabilities)
sudo python3 main.py
```

---

## GUI Layout

Aplikacija ima **tri-panel layout** identičan Wireshark-u:

```
┌─────────────────────────────────────────────────────────────┐
│  [Interface ▼] [▶ Start] [⏹ Stop] [↻ Restart]  [Filter...] │  ← Toolbar
├─────────────────────────────────────────────────────────────┤
│  No. │ Time │ Source │ Destination │ Protocol │ Len │ Info  │  ← Packet List
│  ────┼──────┼────────┼─────────────┼──────────┼─────┼────── │     (Gornji)
│  1   │ ...  │ ...    │ ...         │ TCP      │ ... │ ...   │
├─────────────────────────────────────────────────────────────┤
│  Frame                                                      │  ← Packet Details
│  └─ Ethernet II                                             │     (Srednji)
│     └─ Internet Protocol                                    │
│        └─ Transmission Control Protocol                     │
├─────────────────────────────────────────────────────────────┤
│  00000000  00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff  │  ← Hex Viewer
│  00000010  00 11 22 33 44 55 66 77 88 99 aa bb cc dd ee ff  │     (Donji)
├─────────────────────────────────────────────────────────────┤
│  Ready │ Packets: 0 │ Displayed: 0                           │  ← Status Bar
└─────────────────────────────────────────────────────────────┘
```

---

## Značajke

### Capture funkcionalnost
- [x] Izbor mrežnog interfejsa
- [x] Start/Stop/Restart capture
- [x] Real-time prikaz paketa
- [x] Threading (ne blokira UI)

### Protokoli
- [x] Ethernet
- [x] ARP
- [x] IP (IPv4)
- [x] IPv6
- [x] TCP
- [x] UDP
- [x] ICMP
- [x] HTTP/HTTPS
- [x] DNS (detekcija porta)
- [x] DHCP (detekcija porta)

### Filtriranje
- [x] Filter bar
- [x] Protokol filteri (tcp, udp, icmp, arp, http)
- [x] Port filteri (port 80)
- [x] IP filteri

### File operacije
- [x] Save capture (.pcap)
- [x] Load capture (.pcap)

### UI
- [x] Dark theme
- [x] Boje protokola
- [x] Resizable panels
- [x] Sortiranje tabele
- [x] Scrollanje
- [x] Keyboard shortcuts

---

## Boje Protokola

| Protokol | Boja |
|----------|------|
| TCP | Zelena (#4CAF50) |
| UDP | Plava (#2196F3) |
| ICMP | Narančasta (#FF9800) |
| ARP | Ljubičasta (#9C27B0) |
| HTTP | Roza (#E91E63) |
| HTTPS | Tamno roza (#AD1457) |
| DNS | Cijan (#00BCD4) |
| DHCP | Smeđa (#795548) |

---

## Keyboard Shortcuts

| Shortcut | Akcija |
|----------|--------|
| Ctrl+E | Start capture |
| Ctrl+R | Stop capture |
| Ctrl+O | Open file |
| Ctrl+S | Save file |
| Ctrl+Q | Quit |

---

## Filter Sintaksa

```
ip              # Samo IP paketi
tcp             # Samo TCP paketi
udp             # Samo UDP paketi
icmp            # Samo ICMP paketi
arp             # Samo ARP paketi
http            # Samo HTTP paketi
port 80         # Paketi na portu 80
ip 192.168.1.1  # Paketi s IP adresom
```

---

## Performanse

- Limit: 10,000 paketa (zaštita od prevelike potrošnje RAM-a)
- Virtualized rendering za velike tabele
- Threaded capture za responzivan UI
- Efikasno upravljanje memorijom

---

## Sigurnosne Napomene

⚠️ **Važno:**
- Aplikacija zahtijeva root privilegije ili capabilities za hvatanje paketa
- PCAP datoteke mogu sadržavati osjetljive podatke
- Koristite samo na mrežama koje imate dozvolu nadzirati

---

## Rješavanje Problema

### Problem: Permission denied
```bash
sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
# ili
sudo python3 main.py
```

### Problem: Module not found
```bash
pip3 install -r requirements.txt
```

### Problem: Interface not found
```bash
# Lista dostupnih interfejsa
python3 -c "from scapy.all import get_if_list; print(get_if_list())"
```

---

## Licenca

MIT License - Pogledajte LICENSE datoteku za detalje.

---

## Autor

Wireshark Clone Project

Inspirirano Wireshark-om - vodećim alatom za analizu mrežnih protokola.
