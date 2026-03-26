"""
Packet Table Module
Implements the packet list panel (top panel) similar to Wireshark.
"""

from PyQt6.QtWidgets import (
    QTableWidget, QTableWidgetItem, QHeaderView, QAbstractItemView,
    QMenu, QWidget, QVBoxLayout
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QBrush, QFont


class PacketTable(QWidget):
    """Packet list table widget with real-time updates."""
    
    packet_selected = pyqtSignal(dict)
    
    # Extended protocol colors (Wireshark-like)
    PROTOCOL_COLORS = {
        # Transport layer
        'TCP': QColor('#4CAF50'),           # Green
        'UDP': QColor('#2196F3'),           # Blue
        'ICMP': QColor('#FF9800'),          # Orange
        'ICMPV6': QColor('#FF9800'),        # Orange
        
        # Link layer
        'ARP': QColor('#9C27B0'),           # Purple
        
        # Application layer
        'HTTP': QColor('#E91E63'),          # Pink
        'HTTPS': QColor('#AD1457'),         # Dark Pink
        'FTP': QColor('#795548'),           # Brown
        'FTP-DATA': QColor('#8D6E63'),      # Light Brown
        'SSH': QColor('#00BCD4'),           # Cyan
        'TELNET': QColor('#FF5722'),        # Deep Orange
        'SMTP': QColor('#3F51B5'),          # Indigo
        'POP3': QColor('#673AB7'),          # Deep Purple
        'IMAP': QColor('#9C27B0'),          # Purple
        'DNS': QColor('#009688'),           # Teal
        'DHCP': QColor('#8BC34A'),          # Light Green
        'LDAP': QColor('#607D8B'),          # Blue Grey
        'LDAPS': QColor('#455A64'),         # Dark Blue Grey
        'SNMP': QColor('#CDDC39'),          # Lime
        'SNMP-TRAP': QColor('#AFB42B'),     # Dark Lime
        'SMB': QColor('#FF9800'),           # Orange
        'VNC': QColor('#F44336'),           # Red
        'RDP': QColor('#2196F3'),           # Blue
        'MYSQL': QColor('#FF9800'),         # Orange
        'POSTGRESQL': QColor('#4CAF50'),    # Green
        'HTTP-ALT': QColor('#E91E63'),      # Pink
        
        # Network layer
        'IP': QColor('#607D8B'),            # Blue Grey
        'IPv6': QColor('#455A64'),          # Dark Blue Grey
        'IGMP': QColor('#9E9E9E'),          # Grey
        'GRE': QColor('#795548'),           # Brown
        'ESP': QColor('#FF9800'),           # Orange
        'AH': QColor('#FFC107'),            # Amber
        
        # Default
        'UNKNOWN': QColor('#9E9E9E'),       # Grey
    }
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.packets = []
        self.selected_packet = None
        self.max_packets = 10000  # Limit to prevent memory issues
        
        self._setup_ui()
    
    def _setup_ui(self):
        """Setup the table UI."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Create table
        self.table = QTableWidget()
        self.table.setColumnCount(7)
        self.table.setHorizontalHeaderLabels([
            "No.", "Time", "Source", "Destination", "Protocol", "Length", "Info"
        ])
        
        # Configure table appearance
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.setSortingEnabled(True)
        
        # Set column widths
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        
        self.table.setColumnWidth(0, 60)   # No.
        self.table.setColumnWidth(1, 100)  # Time
        self.table.setColumnWidth(4, 90)   # Protocol
        self.table.setColumnWidth(5, 70)   # Length
        
        # Style the table
        self.table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: none;
                gridline-color: transparent;
            }
            QTableWidget::item {
                padding: 4px 8px;
                border-bottom: 1px solid #2d2d2d;
            }
            QTableWidget::item:selected {
                background-color: #0d7377;
                color: #ffffff;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #e0e0e0;
                padding: 8px;
                border: none;
                border-right: 1px solid #404040;
                font-weight: bold;
            }
            QHeaderView::section:hover {
                background-color: #3d3d3d;
            }
        """)
        
        # Connect signals
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        self.table.itemClicked.connect(self._on_item_clicked)
        
        # Context menu
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self._show_context_menu)
        
        layout.addWidget(self.table)
    
    def add_packet(self, packet_data):
        """Add a packet to the table."""
        self.packets.append(packet_data)
        
        # Limit number of packets
        if len(self.packets) > self.max_packets:
            self.packets.pop(0)
            self.table.removeRow(0)
        
        row = self.table.rowCount()
        self.table.insertRow(row)
        
        # Create table items
        items = [
            self._create_item(str(packet_data.get('number', row + 1))),
            self._create_item(packet_data.get('time', '')),
            self._create_item(packet_data.get('src', '')),
            self._create_item(packet_data.get('dst', '')),
            self._create_item(packet_data.get('protocol', 'UNKNOWN')),
            self._create_item(str(packet_data.get('length', 0))),
            self._create_item(packet_data.get('info', '')),
        ]
        
        # Set items
        for col, item in enumerate(items):
            self.table.setItem(row, col, item)
        
        # Color the protocol column
        protocol = packet_data.get('protocol', 'UNKNOWN').upper()
        if protocol in self.PROTOCOL_COLORS:
            color = self.PROTOCOL_COLORS[protocol]
            items[4].setBackground(QBrush(color))
            items[4].setForeground(QBrush(QColor('#ffffff')))
        
        # Auto-scroll to bottom if capturing
        self.table.scrollToBottom()
    
    def set_packets(self, packets):
        """Set all packets (used for filtering)."""
        self.packets = packets
        self._repopulate_table()
    
    def clear_packets(self):
        """Clear all packets from the table."""
        self.packets.clear()
        self.selected_packet = None
        self.table.setRowCount(0)
    
    def _repopulate_table(self):
        """Repopulate table with current packets."""
        self.table.setRowCount(0)
        
        for packet_data in self.packets:
            row = self.table.rowCount()
            self.table.insertRow(row)
            
            items = [
                self._create_item(str(packet_data.get('number', row + 1))),
                self._create_item(packet_data.get('time', '')),
                self._create_item(packet_data.get('src', '')),
                self._create_item(packet_data.get('dst', '')),
                self._create_item(packet_data.get('protocol', 'UNKNOWN')),
                self._create_item(str(packet_data.get('length', 0))),
                self._create_item(packet_data.get('info', '')),
            ]
            
            for col, item in enumerate(items):
                self.table.setItem(row, col, item)
            
            # Color the protocol column
            protocol = packet_data.get('protocol', 'UNKNOWN').upper()
            if protocol in self.PROTOCOL_COLORS:
                color = self.PROTOCOL_COLORS[protocol]
                items[4].setBackground(QBrush(color))
                items[4].setForeground(QBrush(QColor('#ffffff')))
    
    def _create_item(self, text):
        """Create a table item with proper styling."""
        item = QTableWidgetItem(str(text))
        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEditable)
        item.setFont(QFont("Consolas", 9))
        return item
    
    def _on_selection_changed(self):
        """Handle selection change."""
        selected_rows = self.table.selectedIndexes()
        if selected_rows:
            row = selected_rows[0].row()
            if 0 <= row < len(self.packets):
                self.selected_packet = self.packets[row]
                self.packet_selected.emit(self.selected_packet)
    
    def _on_item_clicked(self, item):
        """Handle item click."""
        row = item.row()
        if 0 <= row < len(self.packets):
            self.selected_packet = self.packets[row]
            self.packet_selected.emit(self.selected_packet)
    
    def _show_context_menu(self, position):
        """Show context menu."""
        menu = QMenu()
        
        copy_action = menu.addAction("Copy")
        copy_action.triggered.connect(self._copy_selected)
        
        menu.addSeparator()
        
        follow_stream_action = menu.addAction("Follow TCP Stream")
        follow_stream_action.triggered.connect(self._follow_stream)
        
        menu.addSeparator()
        
        mark_action = menu.addAction("Mark Packet")
        mark_action.triggered.connect(self._mark_packet)
        
        menu.exec(self.table.viewport().mapToGlobal(position))
    
    def _copy_selected(self):
        """Copy selected packet info to clipboard."""
        if self.selected_packet:
            from PyQt6.QtWidgets import QApplication
            text = str(self.selected_packet)
            QApplication.clipboard().setText(text)
    
    def _follow_stream(self):
        """Follow TCP/UDP stream."""
        if self.selected_packet:
            protocol = self.selected_packet.get('protocol', '')
            if protocol in ['TCP', 'HTTP', 'HTTPS', 'FTP']:
                # TODO: Implement stream following
                pass
    
    def _mark_packet(self):
        """Mark selected packet."""
        if self.selected_packet:
            selected_rows = self.table.selectedIndexes()
            if selected_rows:
                row = selected_rows[0].row()
                for col in range(self.table.columnCount()):
                    item = self.table.item(row, col)
                    if item:
                        item.setBackground(QBrush(QColor('#FFEB3B')))
