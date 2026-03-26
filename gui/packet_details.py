"""
Packet Details Module
Implements the packet details panel (middle panel) with tree view.
"""

from PyQt6.QtWidgets import (
    QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget,
    QAbstractItemView
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QColor


class PacketDetails(QWidget):
    """Packet details tree widget showing protocol layers."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        """Setup the tree widget UI."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        
        # Create tree widget
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.tree.setAlternatingRowColors(True)
        
        # Style the tree
        self.tree.setStyleSheet("""
            QTreeWidget {
                background-color: #1e1e1e;
                color: #e0e0e0;
                border: none;
            }
            QTreeWidget::item {
                padding: 4px 8px;
                border-bottom: 1px solid #2d2d2d;
            }
            QTreeWidget::item:selected {
                background-color: #0d7377;
                color: #ffffff;
            }
            QTreeWidget::item:hover {
                background-color: #2d2d2d;
            }
            QTreeWidget::branch {
                background-color: transparent;
            }
            QTreeWidget::branch:has-children:!has-siblings:closed,
            QTreeWidget::branch:closed:has-children:has-siblings {
                image: none;
                border-left: 5px solid #808080;
                border-top: 5px solid transparent;
                border-bottom: 5px solid transparent;
            }
            QTreeWidget::branch:open:has-children:!has-siblings,
            QTreeWidget::branch:open:has-children:has-siblings {
                image: none;
                border-top: 5px solid #808080;
                border-left: 5px solid transparent;
                border-right: 5px solid transparent;
            }
        """)
        
        # Set font
        font = QFont("Consolas", 9)
        self.tree.setFont(font)
        
        layout.addWidget(self.tree)
    
    def display_packet(self, layers):
        """Display packet layers in the tree."""
        self.tree.clear()
        
        if not layers:
            return
        
        for layer_name, layer_info in layers.items():
            # Create top-level item for each layer
            layer_item = QTreeWidgetItem(self.tree)
            layer_item.setText(0, layer_info.get('summary', layer_name))
            layer_item.setExpanded(True)
            
            # Add layer color indicator
            layer_item.setForeground(0, self._get_layer_color(layer_name))
            
            # Add fields as child items
            fields = layer_info.get('fields', {})
            for field_name, field_value in fields.items():
                field_item = QTreeWidgetItem(layer_item)
                field_item.setText(0, f"  {field_name}: {field_value}")
                field_item.setForeground(0, QColor('#b0b0b0'))
    
    def clear_details(self):
        """Clear all details."""
        self.tree.clear()
    
    def _get_layer_color(self, layer_name):
        """Get color for protocol layer."""
        colors = {
            'Frame': QColor('#FF9800'),      # Orange
            'Ethernet': QColor('#9C27B0'),   # Purple
            'ARP': QColor('#795548'),        # Brown
            'IP': QColor('#2196F3'),         # Blue
            'IPv6': QColor('#03A9F4'),       # Light Blue
            'TCP': QColor('#4CAF50'),        # Green
            'UDP': QColor('#FFEB3B'),        # Yellow
            'ICMP': QColor('#FF5722'),       # Deep Orange
            'HTTP': QColor('#E91E63'),       # Pink
            'DNS': QColor('#00BCD4'),        # Cyan
            'DHCP': QColor('#8BC34A'),       # Light Green
        }
        return colors.get(layer_name, QColor('#e0e0e0'))
