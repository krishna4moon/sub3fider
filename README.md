# sub3fider
1. Multiple Enumeration Methods:
DNS Brute Force - Async DNS resolution with large wordlists

Certificate Transparency - Query CT logs for subdomains

Passive DNS - Query various passive DNS databases

Search Engines - Google dorking and web scraping

DNS Zone Transfer - Attempt AXFR requests

Reverse DNS - Lookup PTR records on IP ranges

Wayback Machine - Historical subdomains from archive.org

GitHub Recon - Search code repositories for subdomains

HTTP Brute Force - Direct HTTP requests to find live hosts

Permutations - Generate subdomain variations


2. Advanced Features:
Async Operations - Fast concurrent DNS resolution

Thread Pooling - Efficient HTTP brute forcing

Wordlist Management - Built-in and customizable wordlists

Permutation Engine - Smart subdomain mutation

Aggressive Mode - Extended scanning with more techniques

Output Formats - Text, JSON, and structured reports

3. Smart Detection:
Multiple DNS record types (A, AAAA, CNAME, MX, NS, TXT)

HTTP status code analysis

Page title extraction

Wildcard detection

Duplicate removal

Validation and verification

4. Performance:
Configurable thread count (default: 100)

Adjustable timeouts

Progress indicators

Real-time statistics

Memory-efficient processing


. Output:
Colored terminal output

File export (text and JSON)

Statistics and timing

Method tracking

Error logging



# Make the installation script executable
chmod +x install_sub3fider.py

# Run installation
python install_sub3fider.py

# Or directly install requirements
pip install -r requirements.txt

# Requirements:
# aiohttp dnspython requests beautifulsoup4 colorama tldextract whois



# Basic usage
python sub3fider.py example.com

# Save results to file
python sub3fider.py example.com -o results.txt

# Aggressive scanning with more threads
python sub3fider.py example.com -a -t 200 -o aggressive.txt

# Verbose output for debugging
python sub3fider.py example.com -v

# All methods (most comprehensive)
python sub3fider.py example.com --all -o complete_scan.txt

# With custom timeout
python sub3fider.py example.com -T 30 -o results.txt
