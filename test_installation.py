#!/usr/bin/env python3
"""
Installation Test Script
Verifies that all dependencies are correctly installed.
"""

import sys


def test_python_version():
    """Test Python version."""
    print("Testing Python version...")
    version = sys.version_info
    if version.major >= 3 and version.minor >= 8:
        print(f"  ✓ Python {version.major}.{version.minor}.{version.micro}")
        return True
    else:
        print(f"  ✗ Python {version.major}.{version.minor}.{version.micro} (requires 3.8+)")
        return False


def test_pyqt6():
    """Test PyQt6 installation."""
    print("Testing PyQt6...")
    try:
        from PyQt6.QtWidgets import QApplication
        from PyQt6.QtCore import QT_VERSION_STR
        print(f"  ✓ PyQt6 {QT_VERSION_STR}")
        return True
    except ImportError as e:
        print(f"  ✗ PyQt6 not installed: {e}")
        return False


def test_scapy():
    """Test Scapy installation."""
    print("Testing Scapy...")
    try:
        import scapy
        from scapy.all import get_if_list
        print(f"  ✓ Scapy {scapy.__version__}")
        return True
    except ImportError as e:
        print(f"  ✗ Scapy not installed: {e}")
        return False


def test_psutil():
    """Test psutil installation."""
    print("Testing psutil...")
    try:
        import psutil
        print(f"  ✓ psutil {psutil.__version__}")
        return True
    except ImportError as e:
        print(f"  ✗ psutil not installed: {e}")
        return False


def test_network_interfaces():
    """Test network interface detection."""
    print("Testing network interface detection...")
    try:
        from scapy.all import get_if_list
        interfaces = get_if_list()
        if interfaces:
            print(f"  ✓ Found {len(interfaces)} interfaces")
            for iface in interfaces[:5]:  # Show first 5
                print(f"    - {iface}")
            return True
        else:
            print("  ⚠ No interfaces found (may need root privileges)")
            return True
    except Exception as e:
        print(f"  ✗ Error detecting interfaces: {e}")
        return False


def test_packet_capture_permission():
    """Test packet capture permissions."""
    print("Testing packet capture permissions...")
    try:
        from scapy.all import sniff
        # Try to create a simple sniffer (won't actually capture)
        print("  ✓ Packet capture libraries available")
        print("  ⚠ Run with sudo or set capabilities for actual capture")
        return True
    except Exception as e:
        print(f"  ✗ Error: {e}")
        return False


def main():
    """Run all tests."""
    print("=" * 50)
    print("Wireshark Clone - Installation Test")
    print("=" * 50)
    print()
    
    tests = [
        test_python_version,
        test_pyqt6,
        test_scapy,
        test_psutil,
        test_network_interfaces,
        test_packet_capture_permission,
    ]
    
    results = []
    for test in tests:
        results.append(test())
        print()
    
    print("=" * 50)
    passed = sum(results)
    total = len(results)
    print(f"Results: {passed}/{total} tests passed")
    
    if passed == total:
        print("✓ All tests passed! You can run the application.")
        print()
        print("To start the application:")
        print("  python3 main.py")
        print()
        print("Or with sudo (if capabilities not set):")
        print("  sudo python3 main.py")
        return 0
    else:
        print("✗ Some tests failed. Please check the errors above.")
        print()
        print("To install missing dependencies:")
        print("  pip3 install -r requirements.txt")
        return 1


if __name__ == "__main__":
    sys.exit(main())
