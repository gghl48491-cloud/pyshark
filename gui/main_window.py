"""
Main Window Module
Implements the main application window with Wireshark-like layout and tabs.
"""

from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QSplitter,
    QToolBar, QPushButton, QComboBox, QLabel, QLineEdit,
    QStatusBar, QFileDialog, QMessageBox, QFrame, QProgressBar,
    QTabWidget, QTableWidget, QTableWidgetItem, QHeaderView,
    QGroupBox, QTextEdit, QCheckBox, QSpinBox, QListWidget,
    QListWidgetItem, QSplitter, QTreeWidget, QTreeWidgetItem
)
from PyQt6.QtCore import Qt, QTimer, pyqtSignal, QThread
from PyQt6.QtGui import QAction, QIcon, QKeySequence, QFont, QColor

from gui.packet_table import PacketTable
from gui.packet_details import PacketDetails
from gui.hex_viewer import HexViewer
from capture.sniffer import PacketSniffer
from capture.parser import PacketParser
from capture.arp_spoofer import ARPSpoofer, ARPMonitor
from capture.protocol_analyzer import ProtocolAnalyzer


class MainWindow(QMainWindow):
    """Main application window with Wireshark-like interface and tabs."""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Wireshark Clone - Python Packet Analyzer")
        self.setMinimumSize(1400, 900)
        
        # Initialize components
        self.sniffer = PacketSniffer()
        self.parser = PacketParser()
        self.arp_spoofer = ARPSpoofer()
        self.arp_monitor = ARPMonitor()
        self.protocol_analyzer = ProtocolAnalyzer()
        
        # Data storage
        self.packets = []
        self.filtered_packets = []
        self.is_capturing = False
        self.packet_counter = 0
        self.selected_interface = None
        
        # Protocol tracking
        self.protocol_stats = {
            'HTTP': 0, 'HTTPS': 0, 'FTP': 0, 'SSH': 0, 'SMTP': 0,
            'POP3': 0, 'IMAP': 0, 'DNS': 0, 'DHCP': 0, 'LDAP': 0,
            'SNMP': 0, 'Telnet': 0, 'TCP': 0, 'UDP': 0, 'ICMP': 0,
            'ARP': 0, 'Other': 0
        }
        
        # Setup UI
        self._create_menu_bar()
        self._create_toolbar()
        self._create_central_widget()
        self._create_status_bar()
        
        # Connect signals
        self._connect_signals()
        
        # Load available interfaces
        self._load_interfaces()
        
        # Apply dark theme
        self._apply_dark_theme()
    
    def _create_menu_bar(self):
        """Create application menu bar."""
        menubar = self.menuBar()
        
        # File menu
        file_menu = menubar.addMenu("&File")
        
        open_action = QAction("&Open...", self)
        open_action.setShortcut(QKeySequence.StandardKey.Open)
        open_action.triggered.connect(self._open_file)
        file_menu.addAction(open_action)
        
        save_action = QAction("&Save...", self)
        save_action.setShortcut(QKeySequence.StandardKey.Save)
        save_action.triggered.connect(self._save_file)
        file_menu.addAction(save_action)
        
        file_menu.addSeparator()
        
        exit_action = QAction("E&xit", self)
        exit_action.setShortcut(QKeySequence.StandardKey.Quit)
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # Capture menu
        capture_menu = menubar.addMenu("C&apture")
        
        start_action = QAction("&Start", self)
        start_action.setShortcut("Ctrl+E")
        start_action.triggered.connect(self._start_capture)
        capture_menu.addAction(start_action)
        
        stop_action = QAction("S&top", self)
        stop_action.setShortcut("Ctrl+R")
        stop_action.triggered.connect(self._stop_capture)
        capture_menu.addAction(stop_action)
        
        restart_action = QAction("&Restart", self)
        restart_action.triggered.connect(self._restart_capture)
        capture_menu.addAction(restart_action)
        
        # Tools menu
        tools_menu = menubar.addMenu("&Tools")
        
        clear_action = QAction("&Clear Packets", self)
        clear_action.triggered.connect(self._clear_packets)
        tools_menu.addAction(clear_action)
        
        stats_action = QAction("Protocol &Statistics", self)
        stats_action.triggered.connect(self._show_protocol_stats)
        tools_menu.addAction(stats_action)
        
        # Help menu
        help_menu = menubar.addMenu("&Help")
        
        about_action = QAction("&About", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)
    
    def _create_toolbar(self):
        """Create main toolbar with capture controls."""
        toolbar = QToolBar("Main Toolbar")
        toolbar.setMovable(False)
        toolbar.setStyleSheet("""
            QToolBar {
                background-color: #2d2d2d;
                border-bottom: 1px solid #404040;
                padding: 5px;
            }
        """)
        self.addToolBar(toolbar)
        
        # Interface selection
        toolbar.addWidget(QLabel("Interface: "))
        self.interface_combo = QComboBox()
        self.interface_combo.setMinimumWidth(200)
        self.interface_combo.setStyleSheet(self._get_combo_style())
        toolbar.addWidget(self.interface_combo)
        
        toolbar.addSeparator()
        
        # Capture control buttons
        self.start_btn = QPushButton("▶ Start")
        self.start_btn.setStyleSheet(self._get_button_style('#4CAF50'))
        self.start_btn.clicked.connect(self._start_capture)
        toolbar.addWidget(self.start_btn)
        
        self.stop_btn = QPushButton("⏹ Stop")
        self.stop_btn.setStyleSheet(self._get_button_style('#f44336'))
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self._stop_capture)
        toolbar.addWidget(self.stop_btn)
        
        self.restart_btn = QPushButton("↻ Restart")
        self.restart_btn.setStyleSheet(self._get_button_style('#2196F3'))
        self.restart_btn.clicked.connect(self._restart_capture)
        toolbar.addWidget(self.restart_btn)
        
        toolbar.addSeparator()
        
        # Advanced filter with dropdown
        toolbar.addWidget(QLabel("Filter: "))
        
        self.filter_combo = QComboBox()
        self.filter_combo.setEditable(True)
        self.filter_combo.setMinimumWidth(250)
        self.filter_combo.setStyleSheet(self._get_combo_style())
        
        # Add preset filters
        self.filter_combo.addItem("")
        self.filter_combo.addItem("ip", "ip")
        self.filter_combo.addItem("tcp", "tcp")
        self.filter_combo.addItem("udp", "udp")
        self.filter_combo.addItem("icmp", "icmp")
        self.filter_combo.addItem("arp", "arp")
        self.filter_combo.addItem("http", "http")
        self.filter_combo.addItem("https", "https")
        self.filter_combo.addItem("ftp", "ftp")
        self.filter_combo.addItem("ssh", "ssh")
        self.filter_combo.addItem("smtp", "smtp")
        self.filter_combo.addItem("pop3", "pop3")
        self.filter_combo.addItem("imap", "imap")
        self.filter_combo.addItem("dns", "dns")
        self.filter_combo.addItem("dhcp", "dhcp")
        self.filter_combo.addItem("ldap", "ldap")
        self.filter_combo.addItem("snmp", "snmp")
        self.filter_combo.addItem("telnet", "telnet")
        self.filter_combo.addItem("port 80", "port 80")
        self.filter_combo.addItem("port 443", "port 443")
        self.filter_combo.addItem("port 22", "port 22")
        self.filter_combo.addItem("port 21", "port 21")
        self.filter_combo.addItem("port 25", "port 25")
        self.filter_combo.addItem("port 53", "port 53")
        self.filter_combo.addItem("port 110", "port 110")
        self.filter_combo.addItem("port 143", "port 143")
        self.filter_combo.addItem("port 389", "port 389")
        self.filter_combo.addItem("port 161", "port 161")
        self.filter_combo.addItem("port 23", "port 23")
        self.filter_combo.addItem("src host 192.168.1.1", "src host 192.168.1.1")
        self.filter_combo.addItem("dst host 192.168.1.1", "dst host 192.168.1.1")
        self.filter_combo.addItem("tcp port 80 and src host 192.168", "tcp port 80 and src host 192.168")
        
        toolbar.addWidget(self.filter_combo)
        
        self.filter_btn = QPushButton("Apply")
        self.filter_btn.setStyleSheet(self._get_button_style('#0d7377'))
        self.filter_btn.clicked.connect(self._apply_filter)
        toolbar.addWidget(self.filter_btn)
        
        self.clear_filter_btn = QPushButton("Clear")
        self.clear_filter_btn.setStyleSheet(self._get_button_style('#555555'))
        self.clear_filter_btn.clicked.connect(self._clear_filter)
        toolbar.addWidget(self.clear_filter_btn)
    
    def _create_central_widget(self):
        """Create central widget with tabs."""
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        layout = QVBoxLayout(central_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Create tab widget
        self.tab_widget = QTabWidget()
        self.tab_widget.setStyleSheet("""
            QTabWidget::pane {
                border: none;
                background-color: #1e1e1e;
            }
            QTabBar::tab {
                background-color: #2d2d2d;
                color: #b0b0b0;
                padding: 10px 20px;
                border: none;
                border-right: 1px solid #404040;
            }
            QTabBar::tab:selected {
                background-color: #1e1e1e;
                color: #ffffff;
                border-bottom: 2px solid #0d7377;
            }
            QTabBar::tab:hover {
                background-color: #3d3d3d;
                color: #ffffff;
            }
        """)
        
        # Tab 1: Packet Capture (main view)
        self.capture_tab = self._create_capture_tab()
        self.tab_widget.addTab(self.capture_tab, "📊 Packet Capture")
        
        # Tab 2: Protocol Analyzer
        self.protocol_tab = self._create_protocol_tab()
        self.tab_widget.addTab(self.protocol_tab, "🔍 Protocol Analyzer")
        
        # Tab 3: ARP Spoofer
        self.arp_tab = self._create_arp_tab()
        self.tab_widget.addTab(self.arp_tab, "⚠️ ARP Spoofer")
        
        # Tab 4: Protocol Statistics
        self.stats_tab = self._create_stats_tab()
        self.tab_widget.addTab(self.stats_tab, "📈 Statistics")
        
        layout.addWidget(self.tab_widget)
    
    def _create_capture_tab(self):
        """Create the main packet capture tab."""
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Create main splitter for vertical layout
        main_splitter = QSplitter(Qt.Orientation.Vertical)
        main_splitter.setHandleWidth(2)
        main_splitter.setStyleSheet("""
            QSplitter::handle {
                background-color: #404040;
            }
            QSplitter::handle:hover {
                background-color: #0d7377;
            }
        """)
        
        # Panel 1: Packet List (top)
        self.packet_table = PacketTable()
        self.packet_table.packet_selected.connect(self._on_packet_selected)
        main_splitter.addWidget(self.packet_table)
        
        # Panel 2: Packet Details (middle)
        self.packet_details = PacketDetails()
        main_splitter.addWidget(self.packet_details)
        
        # Panel 3: Hex Viewer (bottom)
        self.hex_viewer = HexViewer()
        main_splitter.addWidget(self.hex_viewer)
        
        # Set initial sizes (50%, 30%, 20%)
        main_splitter.setSizes([400, 240, 160])
        
        layout.addWidget(main_splitter)
        
        return tab
    
    def _create_protocol_tab(self):
        """Create protocol analyzer tab."""
        tab = QWidget()
        layout = QHBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)
        
        # Left side: Protocol selection
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        
        protocol_group = QGroupBox("Select Protocol")
        protocol_group.setStyleSheet(self._get_groupbox_style())
        protocol_layout = QVBoxLayout(protocol_group)
        
        self.protocol_list = QListWidget()
        self.protocol_list.setStyleSheet(self._get_list_style())
        self.protocol_list.addItems([
            "HTTP", "HTTPS", "FTP", "SSH", "SMTP",
            "POP3", "IMAP", "DNS", "DHCP", "LDAP",
            "SNMP", "Telnet", "TCP", "UDP", "ICMP", "ARP"
        ])
        self.protocol_list.currentTextChanged.connect(self._on_protocol_selected)
        protocol_layout.addWidget(self.protocol_list)
        
        left_layout.addWidget(protocol_group)
        
        # Clear button
        clear_btn = QPushButton("Clear Sessions")
        clear_btn.setStyleSheet(self._get_button_style('#f44336'))
        clear_btn.clicked.connect(self._clear_protocol_sessions)
        left_layout.addWidget(clear_btn)
        
        left_layout.addStretch()
        
        layout.addWidget(left_panel, 1)
        
        # Right side: Sessions and details
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        
        # Sessions table
        sessions_group = QGroupBox("Active Sessions")
        sessions_group.setStyleSheet(self._get_groupbox_style())
        sessions_layout = QVBoxLayout(sessions_group)
        
        self.sessions_table = QTableWidget()
        self.sessions_table.setColumnCount(4)
        self.sessions_table.setHorizontalHeaderLabels(["Session", "Messages", "Last Activity", "Details"])
        self.sessions_table.setStyleSheet(self._get_table_style())
        self.sessions_table.horizontalHeader().setStretchLastSection(True)
        sessions_layout.addWidget(self.sessions_table)
        
        right_layout.addWidget(sessions_group, 1)
        
        # Request/Response details
        details_group = QGroupBox("Request/Response Details")
        details_group.setStyleSheet(self._get_groupbox_style())
        details_layout = QVBoxLayout(details_group)
        
        self.protocol_details = QTextEdit()
        self.protocol_details.setReadOnly(True)
        self.protocol_details.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: 1px solid #404040;
                font-family: Consolas, monospace;
                font-size: 10pt;
            }
        """)
        details_layout.addWidget(self.protocol_details)
        
        right_layout.addWidget(details_group, 2)
        
        layout.addWidget(right_panel, 3)
        
        return tab
    
    def _create_arp_tab(self):
        """Create ARP spoofer tab."""
        tab = QWidget()
        layout = QHBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)
        
        # Left panel: ARP Spoofer controls
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        
        # Spoofer group
        spoofer_group = QGroupBox("ARP Spoofer")
        spoofer_group.setStyleSheet(self._get_groupbox_style())
        spoofer_layout = QVBoxLayout(spoofer_group)
        
        # Target IP
        spoofer_layout.addWidget(QLabel("Target IP:"))
        self.arp_target_ip = QLineEdit()
        self.arp_target_ip.setPlaceholderText("192.168.1.100")
        self.arp_target_ip.setStyleSheet(self._get_input_style())
        spoofer_layout.addWidget(self.arp_target_ip)
        
        # Gateway IP
        spoofer_layout.addWidget(QLabel("Gateway IP:"))
        self.arp_gateway_ip = QLineEdit()
        self.arp_gateway_ip.setPlaceholderText("192.168.1.1")
        self.arp_gateway_ip.setStyleSheet(self._get_input_style())
        spoofer_layout.addWidget(self.arp_gateway_ip)
        
        # Restore checkbox
        self.arp_restore_cb = QCheckBox("Restore ARP on stop")
        self.arp_restore_cb.setChecked(True)
        self.arp_restore_cb.setStyleSheet("color: #e0e0e0;")
        spoofer_layout.addWidget(self.arp_restore_cb)
        
        # Control buttons
        btn_layout = QHBoxLayout()
        
        self.arp_start_btn = QPushButton("Start Spoofing")
        self.arp_start_btn.setStyleSheet(self._get_button_style('#f44336'))
        self.arp_start_btn.clicked.connect(self._start_arp_spoof)
        btn_layout.addWidget(self.arp_start_btn)
        
        self.arp_stop_btn = QPushButton("Stop")
        self.arp_stop_btn.setStyleSheet(self._get_button_style('#555555'))
        self.arp_stop_btn.setEnabled(False)
        self.arp_stop_btn.clicked.connect(self._stop_arp_spoof)
        btn_layout.addWidget(self.arp_stop_btn)
        
        spoofer_layout.addLayout(btn_layout)
        
        # Status
        spoofer_layout.addWidget(QLabel("Status:"))
        self.arp_status = QLabel("Ready")
        self.arp_status.setStyleSheet("color: #4CAF50;")
        spoofer_layout.addWidget(self.arp_status)
        
        left_layout.addWidget(spoofer_group)
        
        # Network Scanner group
        scanner_group = QGroupBox("Network Scanner")
        scanner_group.setStyleSheet(self._get_groupbox_style())
        scanner_layout = QVBoxLayout(scanner_group)
        
        scanner_layout.addWidget(QLabel("Network Range:"))
        self.scan_range = QLineEdit()
        self.scan_range.setPlaceholderText("192.168.1.0/24")
        self.scan_range.setStyleSheet(self._get_input_style())
        scanner_layout.addWidget(self.scan_range)
        
        self.scan_btn = QPushButton("Scan Network")
        self.scan_btn.setStyleSheet(self._get_button_style('#2196F3'))
        self.scan_btn.clicked.connect(self._scan_network)
        scanner_layout.addWidget(self.scan_btn)
        
        left_layout.addWidget(scanner_group)
        
        # ARP Monitor group
        monitor_group = QGroupBox("ARP Monitor")
        monitor_group.setStyleSheet(self._get_groupbox_style())
        monitor_layout = QVBoxLayout(monitor_group)
        
        self.arp_monitor_btn = QPushButton("Start Monitoring")
        self.arp_monitor_btn.setStyleSheet(self._get_button_style('#4CAF50'))
        self.arp_monitor_btn.setCheckable(True)
        self.arp_monitor_btn.clicked.connect(self._toggle_arp_monitor)
        monitor_layout.addWidget(self.arp_monitor_btn)
        
        left_layout.addWidget(monitor_group)
        
        left_layout.addStretch()
        
        layout.addWidget(left_panel, 1)
        
        # Right panel: Results
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        
        # Discovered hosts
        hosts_group = QGroupBox("Discovered Hosts")
        hosts_group.setStyleSheet(self._get_groupbox_style())
        hosts_layout = QVBoxLayout(hosts_group)
        
        self.hosts_table = QTableWidget()
        self.hosts_table.setColumnCount(3)
        self.hosts_table.setHorizontalHeaderLabels(["IP Address", "MAC Address", "Actions"])
        self.hosts_table.setStyleSheet(self._get_table_style())
        self.hosts_table.horizontalHeader().setStretchLastSection(True)
        hosts_layout.addWidget(self.hosts_table)
        
        right_layout.addWidget(hosts_group, 1)
        
        # ARP Log
        log_group = QGroupBox("ARP Activity Log")
        log_group.setStyleSheet(self._get_groupbox_style())
        log_layout = QVBoxLayout(log_group)
        
        self.arp_log = QTextEdit()
        self.arp_log.setReadOnly(True)
        self.arp_log.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: 1px solid #404040;
                font-family: Consolas, monospace;
                font-size: 9pt;
            }
        """)
        log_layout.addWidget(self.arp_log)
        
        right_layout.addWidget(log_group, 2)
        
        layout.addWidget(right_panel, 2)
        
        return tab
    
    def _create_stats_tab(self):
        """Create protocol statistics tab."""
        tab = QWidget()
        layout = QHBoxLayout(tab)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(10)
        
        # Protocol stats table
        stats_group = QGroupBox("Protocol Statistics")
        stats_group.setStyleSheet(self._get_groupbox_style())
        stats_layout = QVBoxLayout(stats_group)
        
        self.stats_table = QTableWidget()
        self.stats_table.setColumnCount(4)
        self.stats_table.setHorizontalHeaderLabels(["Protocol", "Count", "Percentage", "Status"])
        self.stats_table.setStyleSheet(self._get_table_style())
        self.stats_table.horizontalHeader().setStretchLastSection(True)
        stats_layout.addWidget(self.stats_table)
        
        # Populate stats table
        self._update_stats_table()
        
        layout.addWidget(stats_group)
        
        return tab
    
    def _create_status_bar(self):
        """Create status bar with information."""
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        
        # Status labels
        self.capture_status = QLabel("Ready")
        self.status_bar.addWidget(self.capture_status)
        
        self.packet_count_label = QLabel("Packets: 0")
        self.status_bar.addPermanentWidget(self.packet_count_label)
        
        self.filtered_count_label = QLabel("Displayed: 0")
        self.status_bar.addPermanentWidget(self.filtered_count_label)
        
        # Progress bar for loading
        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(150)
        self.progress_bar.setVisible(False)
        self.status_bar.addPermanentWidget(self.progress_bar)
        
        # Apply status bar styling
        self.status_bar.setStyleSheet("""
            QStatusBar {
                background-color: #2d2d2d;
                color: #cccccc;
                border-top: 1px solid #404040;
            }
            QLabel {
                padding: 2px 10px;
            }
        """)
    
    def _connect_signals(self):
        """Connect sniffer signals to UI slots."""
        self.sniffer.packet_captured.connect(self._on_packet_captured)
        self.sniffer.capture_error.connect(self._on_capture_error)
        
        # ARP spoofer signals
        self.arp_spoofer.status_changed.connect(self._on_arp_status)
        self.arp_spoofer.packet_sent.connect(self._on_arp_packet)
        self.arp_spoofer.error_occurred.connect(self._on_arp_error)
        
        # ARP monitor signals
        self.arp_monitor.arp_packet_detected.connect(self._on_arp_detected)
        self.arp_monitor.spoofing_detected.connect(self._on_spoofing_detected)
    
    def _apply_dark_theme(self):
        """Apply dark theme to the application."""
        self.setStyleSheet("""
            QMainWindow {
                background-color: #1e1e1e;
            }
            QWidget {
                background-color: #1e1e1e;
                color: #e0e0e0;
            }
            QMenuBar {
                background-color: #2d2d2d;
                color: #e0e0e0;
                border-bottom: 1px solid #404040;
            }
            QMenuBar::item:selected {
                background-color: #0d7377;
            }
            QMenu {
                background-color: #2d2d2d;
                color: #e0e0e0;
                border: 1px solid #404040;
            }
            QMenu::item:selected {
                background-color: #0d7377;
            }
            QGroupBox {
                font-weight: bold;
                border: 1px solid #404040;
                border-radius: 5px;
                margin-top: 10px;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
        """)
    
    def _get_button_style(self, color):
        """Get button style with specified color."""
        return f"""
            QPushButton {{
                background-color: {color};
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
                font-weight: bold;
            }}
            QPushButton:hover {{
                background-color: {color}dd;
            }}
            QPushButton:pressed {{
                background-color: {color}aa;
            }}
            QPushButton:disabled {{
                background-color: #555555;
                color: #888888;
            }}
        """
    
    def _get_combo_style(self):
        """Get combobox style."""
        return """
            QComboBox {
                background-color: #3d3d3d;
                color: #ffffff;
                border: 1px solid #505050;
                padding: 5px;
                border-radius: 3px;
            }
            QComboBox::drop-down {
                border: none;
            }
            QComboBox QAbstractItemView {
                background-color: #3d3d3d;
                color: #ffffff;
                selection-background-color: #0d7377;
            }
        """
    
    def _get_input_style(self):
        """Get input field style."""
        return """
            QLineEdit {
                background-color: #3d3d3d;
                color: #ffffff;
                border: 1px solid #505050;
                padding: 6px;
                border-radius: 3px;
            }
            QLineEdit:focus {
                border-color: #0d7377;
            }
        """
    
    def _get_groupbox_style(self):
        """Get groupbox style."""
        return """
            QGroupBox {
                color: #e0e0e0;
                border: 1px solid #404040;
                border-radius: 5px;
                margin-top: 10px;
                font-weight: bold;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
        """
    
    def _get_list_style(self):
        """Get list widget style."""
        return """
            QListWidget {
                background-color: #2d2d2d;
                color: #e0e0e0;
                border: 1px solid #404040;
                border-radius: 3px;
            }
            QListWidget::item {
                padding: 8px;
            }
            QListWidget::item:selected {
                background-color: #0d7377;
            }
            QListWidget::item:hover {
                background-color: #3d3d3d;
            }
        """
    
    def _get_table_style(self):
        """Get table widget style."""
        return """
            QTableWidget {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: 1px solid #404040;
                gridline-color: #404040;
            }
            QTableWidget::item {
                padding: 6px;
            }
            QTableWidget::item:selected {
                background-color: #0d7377;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #e0e0e0;
                padding: 8px;
                border: none;
                border-right: 1px solid #404040;
                font-weight: bold;
            }
        """
    
    def _load_interfaces(self):
        """Load available network interfaces."""
        interfaces = self.sniffer.get_interfaces()
        self.interface_combo.clear()
        
        for iface in interfaces:
            display_text = f"{iface['name']} - {iface['description'][:40]}"
            self.interface_combo.addItem(display_text, iface['name'])
    
    def _start_capture(self):
        """Start packet capture."""
        if self.is_capturing:
            return
        
        iface_index = self.interface_combo.currentIndex()
        if iface_index < 0:
            QMessageBox.warning(self, "Warning", "Please select a network interface.")
            return
        
        interface = self.interface_combo.itemData(iface_index)
        
        if len(self.packets) > 0:
            reply = QMessageBox.question(
                self, "Clear Packets",
                "Do you want to clear existing packets before starting?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._clear_packets()
        
        self.is_capturing = True
        self.capture_status.setText(f"Capturing on {interface}...")
        self.start_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.interface_combo.setEnabled(False)
        
        self.sniffer.start_capture(interface)
    
    def _stop_capture(self):
        """Stop packet capture."""
        if not self.is_capturing:
            return
        
        self.is_capturing = False
        self.sniffer.stop_capture()
        
        self.capture_status.setText("Capture stopped")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.interface_combo.setEnabled(True)
    
    def _restart_capture(self):
        """Restart packet capture."""
        self._stop_capture()
        self._clear_packets()
        self._start_capture()
    
    def _clear_packets(self):
        """Clear all captured packets."""
        self.packets.clear()
        self.filtered_packets.clear()
        self.packet_counter = 0
        self.packet_table.clear_packets()
        self.packet_details.clear_details()
        self.hex_viewer.clear()
        self.protocol_analyzer.clear_sessions()
        
        # Reset stats
        for key in self.protocol_stats:
            self.protocol_stats[key] = 0
        self._update_stats_table()
        
        self._update_counts()
    
    def _on_packet_captured(self, packet_data):
        """Handle newly captured packet."""
        self.packet_counter += 1
        packet_data['number'] = self.packet_counter
        
        self.packets.append(packet_data)
        
        # Analyze protocol
        raw_packet = packet_data.get('raw_packet')
        if raw_packet:
            proto_info = self.protocol_analyzer.analyze_packet(packet_data, raw_packet)
            if proto_info:
                packet_data['protocol_info'] = proto_info
        
        # Update protocol stats
        protocol = packet_data.get('protocol', 'Other')
        if protocol in self.protocol_stats:
            self.protocol_stats[protocol] += 1
        else:
            self.protocol_stats['Other'] += 1
        
        # Apply filter
        if self._packet_matches_filter(packet_data):
            self.filtered_packets.append(packet_data)
            self.packet_table.add_packet(packet_data)
        
        self._update_counts()
        self._update_stats_table()
    
    def _on_capture_error(self, error_msg):
        """Handle capture error."""
        self.is_capturing = False
        self.capture_status.setText("Error")
        self.start_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.interface_combo.setEnabled(True)
        
        QMessageBox.critical(self, "Capture Error", f"Failed to capture packets:\n{error_msg}")
    
    def _on_packet_selected(self, packet_data):
        """Handle packet selection from table."""
        if packet_data:
            layers = self.parser.parse_packet_layers(packet_data['raw_packet'])
            self.packet_details.display_packet(layers)
            
            raw_bytes = bytes(packet_data['raw_packet'])
            self.hex_viewer.display_bytes(raw_bytes)
    
    def _apply_filter(self):
        """Apply display filter."""
        filter_text = self.filter_combo.currentText().strip().lower()
        
        self.filtered_packets = []
        
        for packet in self.packets:
            if self._packet_matches_filter(packet, filter_text):
                self.filtered_packets.append(packet)
        
        self.packet_table.set_packets(self.filtered_packets)
        self._update_counts()
    
    def _clear_filter(self):
        """Clear display filter."""
        self.filter_combo.setCurrentIndex(0)
        self.filtered_packets = self.packets.copy()
        self.packet_table.set_packets(self.filtered_packets)
        self._update_counts()
    
    def _packet_matches_filter(self, packet, filter_text=None):
        """Check if packet matches current filter."""
        if filter_text is None:
            filter_text = self.filter_combo.currentText().strip().lower()
        
        if not filter_text:
            return True
        
        # Advanced filter parsing
        filter_parts = filter_text.split()
        
        for part in filter_parts:
            # Protocol filter
            protocols = ['ip', 'tcp', 'udp', 'icmp', 'arp', 'http', 'https', 'dns', 'dhcp',
                        'ftp', 'ssh', 'smtp', 'pop3', 'imap', 'ldap', 'snmp', 'telnet']
            if part in protocols:
                if packet.get('protocol', '').lower() != part:
                    return False
            
            # Port filter
            elif part.startswith('port '):
                try:
                    port = int(part.split()[1])
                    src_port = packet.get('src_port', 0)
                    dst_port = packet.get('dst_port', 0)
                    if src_port != port and dst_port != port:
                        return False
                except (ValueError, IndexError):
                    pass
            
            # Source/destination host filter
            elif part.startswith('src host '):
                ip = part.replace('src host ', '')
                if ip not in packet.get('src', ''):
                    return False
            
            elif part.startswith('dst host '):
                ip = part.replace('dst host ', '')
                if ip not in packet.get('dst', ''):
                    return False
            
            elif part.startswith('host '):
                ip = part.replace('host ', '')
                if ip not in packet.get('src', '') and ip not in packet.get('dst', ''):
                    return False
            
            # Combined filters
            elif 'and' in part or 'or' in part or 'not' in part:
                # Complex filter - simplified handling
                pass
            
            # Generic text search
            else:
                packet_str = str(packet).lower()
                if part not in packet_str:
                    return False
        
        return True
    
    def _update_counts(self):
        """Update packet count displays."""
        self.packet_count_label.setText(f"Packets: {len(self.packets)}")
        self.filtered_count_label.setText(f"Displayed: {len(self.filtered_packets)}")
    
    def _update_stats_table(self):
        """Update protocol statistics table."""
        total = sum(self.protocol_stats.values())
        if total == 0:
            return
        
        self.stats_table.setRowCount(0)
        
        sorted_stats = sorted(
            self.protocol_stats.items(),
            key=lambda x: x[1],
            reverse=True
        )
        
        for protocol, count in sorted_stats:
            if count > 0:
                row = self.stats_table.rowCount()
                self.stats_table.insertRow(row)
                
                percentage = (count / total) * 100 if total > 0 else 0
                
                self.stats_table.setItem(row, 0, QTableWidgetItem(protocol))
                self.stats_table.setItem(row, 1, QTableWidgetItem(str(count)))
                self.stats_table.setItem(row, 2, QTableWidgetItem(f"{percentage:.1f}%"))
                
                status = "Active" if count > 0 else "-"
                self.stats_table.setItem(row, 3, QTableWidgetItem(status))
    
    def _on_protocol_selected(self, protocol):
        """Handle protocol selection in analyzer tab."""
        if not protocol:
            return
        
        sessions = self.protocol_analyzer.get_top_sessions(protocol, limit=20)
        
        self.sessions_table.setRowCount(0)
        
        for session in sessions:
            row = self.sessions_table.rowCount()
            self.sessions_table.insertRow(row)
            
            self.sessions_table.setItem(row, 0, QTableWidgetItem(session['session_id']))
            self.sessions_table.setItem(row, 1, QTableWidgetItem(str(session['message_count'])))
            self.sessions_table.setItem(row, 2, QTableWidgetItem("Active"))
            
            # Format details
            details = ""
            for msg in session['messages'][-3:]:
                if isinstance(msg, dict):
                    details += f"{msg.get('summary', '...')}\n"
            
            self.sessions_table.setItem(row, 3, QTableWidgetItem(details[:100]))
        
        # Update details view
        self.protocol_details.clear()
        details_text = f"=== {protocol} Sessions ===\n\n"
        
        for session in sessions[:5]:
            details_text += f"Session: {session['session_id']}\n"
            details_text += f"Messages: {session['message_count']}\n"
            details_text += "Recent activity:\n"
            
            for msg in session['messages'][-5:]:
                if isinstance(msg, dict):
                    details_text += f"  [{msg.get('type', '?')}] {msg.get('summary', '...')}\n"
            
            details_text += "\n" + "-" * 50 + "\n\n"
        
        self.protocol_details.setText(details_text)
    
    def _clear_protocol_sessions(self):
        """Clear protocol analyzer sessions."""
        self.protocol_analyzer.clear_sessions()
        self.sessions_table.setRowCount(0)
        self.protocol_details.clear()
    
    def _start_arp_spoof(self):
        """Start ARP spoofing."""
        target_ip = self.arp_target_ip.text().strip()
        gateway_ip = self.arp_gateway_ip.text().strip()
        
        if not target_ip or not gateway_ip:
            QMessageBox.warning(self, "Warning", "Please enter both Target IP and Gateway IP")
            return
        
        iface_index = self.interface_combo.currentIndex()
        interface = self.interface_combo.itemData(iface_index) if iface_index >= 0 else None
        
        if not interface:
            QMessageBox.warning(self, "Warning", "Please select a network interface")
            return
        
        self.arp_spoofer.restore_on_stop = self.arp_restore_cb.isChecked()
        
        if self.arp_spoofer.start_spoofing(target_ip, gateway_ip, interface):
            self.arp_start_btn.setEnabled(False)
            self.arp_stop_btn.setEnabled(True)
    
    def _stop_arp_spoof(self):
        """Stop ARP spoofing."""
        self.arp_spoofer.stop_spoofing()
        self.arp_start_btn.setEnabled(True)
        self.arp_stop_btn.setEnabled(False)
    
    def _scan_network(self):
        """Scan network for hosts."""
        network_range = self.scan_range.text().strip()
        if not network_range:
            network_range = "192.168.1.0/24"
        
        self.arp_log.append(f"Scanning {network_range}...")
        
        hosts = self.arp_spoofer.scan_network(network_range)
        
        self.hosts_table.setRowCount(0)
        
        for host in hosts:
            row = self.hosts_table.rowCount()
            self.hosts_table.insertRow(row)
            
            self.hosts_table.setItem(row, 0, QTableWidgetItem(host['ip']))
            self.hosts_table.setItem(row, 1, QTableWidgetItem(host['mac']))
            
            # Add "Set as Target" button
            btn = QPushButton("Set as Target")
            btn.clicked.connect(lambda checked, ip=host['ip']: self.arp_target_ip.setText(ip))
            self.hosts_table.setCellWidget(row, 2, btn)
        
        self.arp_log.append(f"Found {len(hosts)} hosts")
    
    def _toggle_arp_monitor(self):
        """Toggle ARP monitoring."""
        if self.arp_monitor_btn.isChecked():
            iface_index = self.interface_combo.currentIndex()
            interface = self.interface_combo.itemData(iface_index) if iface_index >= 0 else None
            
            if interface:
                self.arp_monitor.start_monitoring(interface)
                self.arp_monitor_btn.setText("Stop Monitoring")
                self.arp_log.append("ARP monitoring started")
            else:
                self.arp_monitor_btn.setChecked(False)
        else:
            self.arp_monitor.stop_monitoring()
            self.arp_monitor_btn.setText("Start Monitoring")
            self.arp_log.append("ARP monitoring stopped")
    
    def _on_arp_status(self, status):
        """Handle ARP spoofer status update."""
        self.arp_status.setText(status)
        self.arp_log.append(f"[STATUS] {status}")
    
    def _on_arp_packet(self, msg):
        """Handle ARP packet sent notification."""
        self.arp_log.append(f"[PACKET] {msg}")
    
    def _on_arp_error(self, error):
        """Handle ARP spoofer error."""
        self.arp_log.append(f"[ERROR] {error}")
        QMessageBox.critical(self, "ARP Error", error)
    
    def _on_arp_detected(self, arp_info):
        """Handle detected ARP packet."""
        op = arp_info.get('operation', 'unknown')
        src_ip = arp_info.get('src_ip', '')
        src_mac = arp_info.get('src_mac', '')
        dst_ip = arp_info.get('dst_ip', '')
        
        self.arp_log.append(f"[ARP {op.upper()}] {src_ip} ({src_mac}) -> {dst_ip}")
    
    def _on_spoofing_detected(self, msg):
        """Handle spoofing detection."""
        self.arp_log.append(f"[ALERT] {msg}")
        QMessageBox.warning(self, "ARP Spoofing Detected!", msg)
    
    def _show_protocol_stats(self):
        """Show protocol statistics."""
        self.tab_widget.setCurrentIndex(3)  # Switch to stats tab
    
    def _open_file(self):
        """Open pcap file."""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open Capture File", "",
            "PCAP Files (*.pcap *.pcapng);;All Files (*)"
        )
        
        if file_path:
            self._clear_packets()
            self.progress_bar.setVisible(True)
            self.progress_bar.setRange(0, 0)
            self.capture_status.setText("Loading...")
            
            try:
                packets = self.sniffer.load_from_file(file_path)
                for packet in packets:
                    self._on_packet_captured(packet)
                
                self.capture_status.setText(f"Loaded {len(packets)} packets")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to load file:\n{str(e)}")
                self.capture_status.setText("Load failed")
            finally:
                self.progress_bar.setVisible(False)
    
    def _save_file(self):
        """Save capture to pcap file."""
        if not self.packets:
            QMessageBox.information(self, "Info", "No packets to save.")
            return
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Capture File", "",
            "PCAP Files (*.pcap);;All Files (*)"
        )
        
        if file_path:
            try:
                self.sniffer.save_to_file(file_path, self.packets)
                self.capture_status.setText(f"Saved to {file_path}")
            except Exception as e:
                QMessageBox.critical(self, "Error", f"Failed to save file:\n{str(e)}")
    
    def _show_about(self):
        """Show about dialog."""
        QMessageBox.about(
            self, "About Wireshark Clone",
            """<h2>Wireshark Clone 2.0</h2>
            <p>Advanced Python Packet Analyzer</p>
            <p><b>Features:</b></p>
            <ul>
                <li>Real-time packet capture</li>
                <li>Protocol analysis (HTTP, FTP, SSH, SMTP, DNS, LDAP, etc.)</li>
                <li>Request/Response tracking</li>
                <li>ARP Spoofing tools</li>
                <li>Advanced filtering</li>
                <li>Protocol statistics</li>
                <li>PCAP file support</li>
            </ul>
            <p>Built with PyQt6 and Scapy</p>"""
        )
    
    def closeEvent(self, event):
        """Handle window close event."""
        if self.is_capturing:
            self._stop_capture()
        
        if self.arp_spoofer.is_spoofing:
            self.arp_spoofer.stop_spoofing()
        
        if self.arp_monitor.is_monitoring:
            self.arp_monitor.stop_monitoring()
        
        event.accept()
