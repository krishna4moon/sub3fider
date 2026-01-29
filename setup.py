#!/usr/bin/env python3
"""
Sub3fider Installation Script
"""

import subprocess
import sys
import os
import platform

def check_python_version():
    """Check Python version"""
    if sys.version_info < (3, 7):
        print("[!] Python 3.7+ is required")
        sys.exit(1)
    
    print(f"[+] Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro} detected")

def install_package(package, upgrade=False):
    """Install a Python package"""
    cmd = [sys.executable, "-m", "pip", "install", package]
    if upgrade:
        cmd.append("--upgrade")
    
    try:
        print(f"[*] Installing {package}...")
        subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        print(f"[+] Successfully installed {package}")
        return True
    except subprocess.CalledProcessError:
        print(f"[-] Failed to install {package}")
        return False

def install_requirements():
    """Install required packages"""
    required_packages = [
        'aiohttp>=3.8.0',
        'dnspython>=2.3.0',
        'requests>=2.28.0',
        'beautifulsoup4>=4.11.0',
        'colorama>=0.4.6',
        'tldextract>=3.4.0',
        'whois>=0.9.27'
    ]
    
    optional_packages = [
        'censys>=2.1.9',
        'shodan>=1.28.0',
        'virustotal-api>=1.1.11'
    ]
    
    print("\n[*] Installing required packages...")
    
    # Upgrade pip first
    install_package("pip", upgrade=True)
    
    # Install required packages
    success = True
    for package in required_packages:
        if not install_package(package):
            success = False
    
    # Ask about optional packages
    print("\n[*] Optional packages (for enhanced features):")
    print("    - censys: Censys.io API integration")
    print("    - shodan: Shodan API integration")
    print("    - virustotal-api: VirusTotal API integration")
    
    response = input("\n[?] Install optional packages? (y/n): ").lower()
    if response in ['y', 'yes']:
        for package in optional_packages:
            install_package(package)
    
    return success

def setup_wordlists():
    """Setup wordlists directory"""
    wordlists_dir = "wordlists"
    
    if not os.path.exists(wordlists_dir):
        os.makedirs(wordlists_dir)
        print(f"[+] Created directory: {wordlists_dir}")
    
    # Create common subdomains wordlist
    common_wordlist = os.path.join(wordlists_dir, "common_subdomains.txt")
    
    if not os.path.exists(common_wordlist):
        # This is a sample - in practice, you'd want a larger wordlist
        common_subs = [
            'www', 'mail', 'ftp', 'admin', 'blog', 'test',
            'dev', 'staging', 'api', 'mobile', 'secure',
            'webmail', 'portal', 'cpanel', 'whm', 'webdisk',
            'ns1', 'ns2', 'ns3', 'dns1', 'dns2', 'mx1', 'mx2',
            'email', 'shop', 'store', 'news', 'forum', 'wiki',
            'docs', 'support', 'help', 'status', 'monitor',
            'analytics', 'stats', 'git', 'svn', 'jenkins',
            'vpn', 'remote', 'ssh', 'telnet', 'rdp'
        ]
        
        with open(common_wordlist, 'w') as f:
            f.write('\n'.join(common_subs))
        
        print(f"[+] Created wordlist: {common_wordlist}")
    
    return True

def check_os_dependencies():
    """Check OS-specific dependencies"""
    system = platform.system()
    
    print(f"\n[*] Detected OS: {system}")
    
    if system == "Linux":
        print("[*] Linux detected")
        print("[*] You may need to install libcurl and libssl development packages:")
        print("    Ubuntu/Debian: sudo apt-get install libcurl4-openssl-dev libssl-dev")
        print("    Fedora: sudo dnf install libcurl-devel openssl-devel")
        print("    Arch: sudo pacman -S curl openssl")
    
    elif system == "Darwin":  # macOS
        print("[*] macOS detected")
        print("[*] You may need to install OpenSSL:")
        print("    brew install openssl")
    
    elif system == "Windows":
        print("[*] Windows detected")
        print("[*] Ensure you have Visual C++ Build Tools installed")
    
    return True

def make_executable():
    """Make the script executable on Unix-like systems"""
    if platform.system() != "Windows":
        try:
            subprocess.run(['chmod', '+x', 'sub3fider.py'], check=True)
            print("[+] Made sub3fider.py executable")
        except:
            print("[-] Could not make script executable")

def main():
    """Main installation function"""
    print("""
    ╔═══════════════════════════════════════════════════╗
    ║              SUB3FIDER INSTALLATION              ║
    ║        Advanced Subdomain Enumeration Tool       ║
    ╚═══════════════════════════════════════════════════╝
    """)
    
    # Check Python version
    check_python_version()
    
    # Check OS dependencies
    check_os_dependencies()
    
    # Install requirements
    if not install_requirements():
        print("\n[!] Some packages failed to install")
        print("[*] Trying to continue anyway...")
    
    # Setup wordlists
    setup_wordlists()
    
    # Make executable
    make_executable()
    
    print("\n" + "="*60)
    print("[+] Installation completed successfully!")
    print("\nUsage examples:")
    print("  python sub3fider.py example.com")
    print("  python sub3fider.py example.com -a -o results.txt")
    print("  python sub3fider.py example.com --all -t 200 -v")
    print("\nFor help:")
    print("  python sub3fider.py --help")
    print("\nLegal Notice:")
    print("⚠️  Use responsibly and only on systems you own or have permission to test!")
    print("="*60)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n[!] Installation interrupted by user")
        sys.exit(1)
    except Exception as e:
        print(f"\n\n[!] Installation failed: {e}")
        sys.exit(1)