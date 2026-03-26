#!/usr/bin/env python3
"""
Wireshark Clone - Python Packet Analyzer
Main entry point of the application

Usage:
    python3 main.py
    
Requirements:
    - Linux operating system
    - Root privileges for packet capture (or appropriate capabilities)
    - Python 3.8+
"""

import sys
import os

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont
from gui.main_window import MainWindow


def main():
    """Main application entry point."""
    # Enable high DPI scaling
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    
    # Create application
    app = QApplication(sys.argv)
    app.setApplicationName("Wireshark Clone")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("PacketAnalyzer")
    
    # Set application-wide font
    font = QFont("Consolas", 9)
    font.setStyleHint(QFont.StyleHint.Monospace)
    app.setFont(font)
    
    # Set dark palette as default
    app.setStyle("Fusion")
    
    # Create and show main window
    window = MainWindow()
    window.show()
    
    # Run application
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
