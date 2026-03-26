#!/bin/bash
# Wireshark Clone - Setup Script for Linux
# This script installs all dependencies and sets up the application

set -e

echo "=========================================="
echo "Wireshark Clone - Setup Script"
echo "=========================================="
echo ""

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

# Detect Linux distribution
detect_distro() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        echo $ID
    elif [ -f /etc/redhat-release ]; then
        echo "fedora"
    elif [ -f /etc/arch-release ]; then
        echo "arch"
    else
        echo "unknown"
    fi
}

DISTRO=$(detect_distro)
echo "Detected distribution: $DISTRO"
echo ""

# Check if running as root
if [ "$EUID" -eq 0 ]; then 
   echo -e "${RED}Please do not run this script as root${NC}"
   exit 1
fi

# Function to install dependencies for Ubuntu/Debian
install_debian() {
    echo -e "${YELLOW}Installing dependencies for Debian/Ubuntu...${NC}"
    
    sudo apt update
    sudo apt install -y \
        python3 \
        python3-pip \
        python3-venv \
        libpcap-dev \
        tcpdump \
        qtbase5-dev \
        libqt5svg5-dev
}

# Function to install dependencies for Fedora
install_fedora() {
    echo -e "${YELLOW}Installing dependencies for Fedora...${NC}"
    
    sudo dnf install -y \
        python3 \
        python3-pip \
        libpcap-devel \
        tcpdump \
        qt5-qtbase-devel \
        qt5-qtsvg-devel
}

# Function to install dependencies for Arch
install_arch() {
    echo -e "${YELLOW}Installing dependencies for Arch Linux...${NC}"
    
    sudo pacman -S --needed \
        python \
        python-pip \
        libpcap \
        tcpdump \
        qt5-base \
        qt5-svg
}

# Install system dependencies
echo "Installing system dependencies..."
case $DISTRO in
    ubuntu|debian|linuxmint|pop)
        install_debian
        ;;
    fedora|rhel|centos)
        install_fedora
        ;;
    arch|manjaro)
        install_arch
        ;;
    *)
        echo -e "${RED}Unsupported distribution: $DISTRO${NC}"
        echo "Please install dependencies manually:"
        echo "  - Python 3.8+"
        echo "  - libpcap-dev"
        echo "  - tcpdump"
        echo "  - Qt5 development files"
        exit 1
        ;;
esac

echo ""
echo -e "${GREEN}System dependencies installed successfully!${NC}"
echo ""

# Check Python version
echo "Checking Python version..."
PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
REQUIRED_VERSION="3.8"

if [ "$(printf '%s\n' "$REQUIRED_VERSION" "$PYTHON_VERSION" | sort -V | head -n1)" != "$REQUIRED_VERSION" ]; then 
    echo -e "${RED}Python 3.8 or higher is required (found $PYTHON_VERSION)${NC}"
    exit 1
fi

echo "Python version: $PYTHON_VERSION ✓"
echo ""

# Create virtual environment (optional)
read -p "Create virtual environment? (recommended) [Y/n]: " create_venv
if [[ ! $create_venv =~ ^[Nn]$ ]]; then
    echo "Creating virtual environment..."
    python3 -m venv venv
    source venv/bin/activate
    echo -e "${GREEN}Virtual environment created and activated${NC}"
fi

echo ""

# Install Python dependencies
echo "Installing Python dependencies..."
pip3 install --upgrade pip
pip3 install -r requirements.txt

echo ""
echo -e "${GREEN}Python dependencies installed successfully!${NC}"
echo ""

# Set capabilities (optional)
echo "Setting up packet capture permissions..."
echo "You have two options:"
echo "  1. Set capabilities on Python (recommended for development)"
echo "  2. Run with sudo each time"
echo ""

read -p "Set capabilities on Python? [Y/n]: " set_caps
if [[ ! $set_caps =~ ^[Nn]$ ]]; then
    echo "Setting capabilities..."
    sudo setcap cap_net_raw,cap_net_admin=eip $(which python3)
    echo -e "${GREEN}Capabilities set successfully!${NC}"
    echo "You can now run the application without sudo"
else
    echo -e "${YELLOW}Capabilities not set. You'll need to run with sudo.${NC}"
fi

echo ""

# Create desktop entry (optional)
read -p "Create desktop entry? [y/N]: " create_desktop
if [[ $create_desktop =~ ^[Yy]$ ]]; then
    echo "Creating desktop entry..."
    
    # Get absolute path
    SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
    
    cat > /tmp/wireshark-clone.desktop << EOF
[Desktop Entry]
Name=Wireshark Clone
Comment=Python Packet Analyzer
Exec=python3 $SCRIPT_DIR/main.py
Icon=$SCRIPT_DIR/resources/icon.png
Terminal=false
Type=Application
Categories=Network;System;Monitor;
Keywords=packet;capture;network;sniffer;
EOF

    sudo mv /tmp/wireshark-clone.desktop /usr/share/applications/
    echo -e "${GREEN}Desktop entry created!${NC}"
fi

echo ""
echo "=========================================="
echo -e "${GREEN}Setup completed successfully!${NC}"
echo "=========================================="
echo ""
echo "To run the application:"
echo "  python3 main.py"
echo ""
echo "Or with sudo (if capabilities not set):"
echo "  sudo python3 main.py"
echo ""
echo "For help and documentation, see README.md"
echo ""
