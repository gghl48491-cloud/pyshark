"""
Hex Viewer Module
Implements the packet bytes panel (bottom panel) with hex dump view.
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QScrollArea, QFrame
)
from PyQt6.QtCore import Qt, QSize
from PyQt6.QtGui import QFont, QColor, QPainter, QFontMetrics


class HexViewer(QWidget):
    """Hex dump viewer widget similar to Wireshark's packet bytes panel."""
    
    BYTES_PER_LINE = 16
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = b''
        self._setup_ui()
    
    def _setup_ui(self):
        """Setup the hex viewer UI."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Header
        header = QWidget()
        header.setStyleSheet("background-color: #2d2d2d; border-bottom: 1px solid #404040;")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(10, 5, 10, 5)
        
        offset_label = QLabel("Offset")
        offset_label.setFont(QFont("Consolas", 9, QFont.Weight.Bold))
        offset_label.setStyleSheet("color: #e0e0e0;")
        offset_label.setFixedWidth(80)
        header_layout.addWidget(offset_label)
        
        hex_label = QLabel("Hex Bytes")
        hex_label.setFont(QFont("Consolas", 9, QFont.Weight.Bold))
        hex_label.setStyleSheet("color: #e0e0e0;")
        hex_label.setFixedWidth(400)
        header_layout.addWidget(hex_label)
        
        ascii_label = QLabel("ASCII")
        ascii_label.setFont(QFont("Consolas", 9, QFont.Weight.Bold))
        ascii_label.setStyleSheet("color: #e0e0e0;")
        header_layout.addWidget(ascii_label)
        
        header_layout.addStretch()
        layout.addWidget(header)
        
        # Scroll area for hex content
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("""
            QScrollArea {
                background-color: #1e1e1e;
                border: none;
            }
            QScrollBar:vertical {
                background-color: #2d2d2d;
                width: 12px;
            }
            QScrollBar::handle:vertical {
                background-color: #505050;
                min-height: 20px;
                border-radius: 6px;
            }
            QScrollBar::handle:vertical:hover {
                background-color: #606060;
            }
        """)
        
        # Hex content widget
        self.hex_content = HexContentWidget()
        scroll.setWidget(self.hex_content)
        
        layout.addWidget(scroll)
    
    def display_bytes(self, data):
        """Display raw bytes as hex dump."""
        self.data = data
        self.hex_content.set_data(data)
    
    def clear(self):
        """Clear the hex view."""
        self.data = b''
        self.hex_content.set_data(b'')


class HexContentWidget(QWidget):
    """Custom widget for rendering hex dump content."""
    
    BYTES_PER_LINE = 16
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.data = b''
        self.font = QFont("Consolas", 9)
        self.setFont(self.font)
        
        # Colors
        self.offset_color = QColor('#FF9800')      # Orange
        self.hex_color = QColor('#4CAF50')         # Green
        self.ascii_color = QColor('#2196F3')       # Blue
        self.null_color = QColor('#555555')        # Gray for null bytes
        
        # Calculate dimensions
        fm = QFontMetrics(self.font)
        self.line_height = fm.height() + 4
        self.char_width = fm.horizontalAdvance('0')
        
        # Set minimum height
        self.setMinimumHeight(200)
    
    def set_data(self, data):
        """Set the data to display."""
        self.data = data
        
        # Calculate required height
        num_lines = (len(data) + self.BYTES_PER_LINE - 1) // self.BYTES_PER_LINE
        height = max(200, num_lines * self.line_height + 20)
        self.setMinimumHeight(height)
        
        self.update()
    
    def paintEvent(self, event):
        """Paint the hex dump."""
        painter = QPainter(self)
        painter.setFont(self.font)
        
        # Background
        painter.fillRect(self.rect(), QColor('#1e1e1e'))
        
        if not self.data:
            painter.setPen(QColor('#666666'))
            painter.drawText(10, 30, "No data to display")
            return
        
        x_offset = 10
        y = self.line_height
        
        for line_num in range(0, len(self.data), self.BYTES_PER_LINE):
            line_data = self.data[line_num:line_num + self.BYTES_PER_LINE]
            
            # Draw offset
            painter.setPen(self.offset_color)
            offset_text = f"{line_num:08x}"
            painter.drawText(x_offset, y, offset_text)
            
            # Draw hex bytes
            hex_x = x_offset + 100
            painter.setPen(self.hex_color)
            
            hex_values = []
            for i, byte in enumerate(line_data):
                hex_x_pos = hex_x + i * 24
                
                # Color null bytes differently
                if byte == 0:
                    painter.setPen(self.null_color)
                else:
                    painter.setPen(self.hex_color)
                
                hex_text = f"{byte:02x}"
                painter.drawText(hex_x_pos, y, hex_text)
                hex_values.append(hex_text)
            
            # Draw ASCII representation
            ascii_x = hex_x + self.BYTES_PER_LINE * 24 + 20
            painter.setPen(self.ascii_color)
            
            ascii_chars = []
            for byte in line_data:
                if 32 <= byte <= 126:
                    ascii_chars.append(chr(byte))
                else:
                    ascii_chars.append('.')
            
            ascii_text = ''.join(ascii_chars)
            painter.drawText(ascii_x, y, ascii_text)
            
            y += self.line_height
            
            # Stop if we've drawn enough lines
            if y > self.height():
                break
        
        painter.end()
    
    def sizeHint(self):
        """Return the preferred size."""
        num_lines = max(1, (len(self.data) + self.BYTES_PER_LINE - 1) // self.BYTES_PER_LINE)
        height = num_lines * self.line_height + 20
        return QSize(self.width(), height)
