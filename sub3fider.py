#!/usr/bin/env python3
"""
SUB3FIDER - Advanced Subdomain Enumeration Tool
Find subdomains using all possible methods
"""

import argparse
import asyncio
import aiohttp
import dns.asyncresolver
import dns.resolver
import socket
import sys
import os
import json
import re
import itertools
import hashlib
import time
from typing import List, Set, Dict, Optional
from urllib.parse import urlparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import threading
import signal
import ssl
import csv
from datetime import datetime
import whois
from colorama import init, Fore, Style
import requests
from bs4 import BeautifulSoup
import tldextract

# Initialize colorama
init(autoreset=True)

class Sub3fider:
    def __init__(self, domain: str, output_file: str = None, threads: int = 100, 
                 timeout: int = 10, verbose: bool = False, aggressive: bool = False):
        """
        Initialize Sub3fider
        
        Args:
            domain: Target domain
            output_file: Output file path
            threads: Number of threads
            timeout: Request timeout
            verbose: Verbose output
            aggressive: Aggressive scanning mode
        """
        self.domain = domain.strip().lower()
        self.output_file = output_file
        self.threads = threads
        self.timeout = timeout
        self.verbose = verbose
        self.aggressive = aggressive
        self.found_subdomains: Set[str] = set()
        self.lock = threading.Lock()
        self.session = None
        self.stop_event = threading.Event()
        
        # Statistics
        self.stats = {
            'start_time': time.time(),
            'subdomains_found': 0,
            'methods_used': [],
            'errors': 0
        }
        

        
        # Setup user agents
        self.user_agents = [
            'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36',
            'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36',
            'Sub3fider/1.0 (+https://github.com/sub3fider)'
        ]
        
        # Common subdomain patterns
        self.common_prefixes = [
            'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'admin', 'blog',
            'test', 'dev', 'staging', 'prod', 'api', 'mobile', 'secure',
            'webmail', 'portal', 'cpanel', 'whm', 'webdisk', 'webhost',
            'ns1', 'ns2', 'ns3', 'ns4', 'dns1', 'dns2', 'mx1', 'mx2',
            'email', 'shop', 'store', 'news', 'forum', 'wiki', 'docs',
            'support', 'help', 'status', 'monitor', 'analytics', 'stats',
            'git', 'svn', 'jenkins', 'docker', 'k8s', 'kubernetes',
            'vpn', 'remote', 'ssh', 'telnet', 'rdp', 'ftp', 'sftp',
            'owa', 'exchange', 'lync', 'teams', 'sharepoint', 'onedrive',
            'aws', 'azure', 'gcp', 'cloud', 'cdn', 'origin', 'edge',
            'static', 'assets', 'media', 'images', 'img', 'cdn', 'js',
            'css', 'fonts', 'download', 'upload', 'video', 'stream',
            'auth', 'login', 'signin', 'register', 'account', 'profile',
            'api-docs', 'swagger', 'graphql', 'rest', 'soap', 'xml',
            'json', 'rpc', 'grpc', 'websocket', 'wss', 'ws',
            'internal', 'private', 'secret', 'hidden', 'backup', 'archive',
            'old', 'new', 'temp', 'tmp', 'cache', 'session', 'redis',
            'mysql', 'postgres', 'mongodb', 'elasticsearch', 'kibana',
            'grafana', 'prometheus', 'zabbix', 'nagios', 'icinga',
            'jenkins', 'teamcity', 'bamboo', 'gitlab', 'github', 'bitbucket',
            'jira', 'confluence', 'trello', 'slack', 'mattermost',
            'wordpress', 'joomla', 'drupal', 'magento', 'prestashop',
            'shopify', 'woocommerce', 'opencart', 'oscommerce'
        ]
        
        # Common subdomain suffixes
        self.common_suffixes = [
            '-dev', '-test', '-staging', '-prod', '-uat', '-qa',
            '-live', '-demo', '-backup', '-archive', '-old', '-new',
            '-mobile', '-api', '-admin', '-secure', '-vpn', '-cdn',
            '-static', '-assets', '-media', '-images', '-video',
            '-download', '-upload', '-mail', '-email', '-webmail',
            '-blog', '-news', '-forum', '-wiki', '-docs', '-help',
            '-support', '-status', '-monitor', '-analytics', '-stats'
        ]
        
        # Permutation patterns
        self.permutation_patterns = [
            '{prefix}{suffix}.{domain}',
            '{prefix}-{suffix}.{domain}',
            '{prefix}_{suffix}.{domain}',
            '{suffix}{prefix}.{domain}',
            '{suffix}-{prefix}.{domain}',
            '{suffix}_{prefix}.{domain}'
        ]
                     
        # Load wordlists
        self.wordlists = self.load_wordlists()
                     
        print(f"{Fore.CYAN}┌─────────────────────────────────────────────┐{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│           {Fore.YELLOW}SUB3FIDER v2.0{Fore.CYAN} - Advanced Enumeration  │{Style.RESET_ALL}")
        print(f"{Fore.CYAN}└─────────────────────────────────────────────┘{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[*] Target: {Fore.WHITE}{self.domain}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[*] Threads: {Fore.WHITE}{self.threads}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[*] Timeout: {Fore.WHITE}{self.timeout}s{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[*] Aggressive: {Fore.WHITE}{self.aggressive}{Style.RESET_ALL}")
        print(f"{Fore.GREEN}[*] Verbose: {Fore.WHITE}{self.verbose}{Style.RESET_ALL}")
        print()
        
    def load_wordlists(self) -> Dict[str, List[str]]:
        """Load subdomain wordlists from various sources"""
        wordlists = {}
        
        # Common subdomains wordlist
        common_subdomains = [
            # Infrastructure
            'www', 'mail', 'ftp', 'smtp', 'pop', 'imap', 'admin', 'webmail',
            'portal', 'cpanel', 'whm', 'webdisk', 'webhost', 'ns1', 'ns2',
            'ns3', 'ns4', 'dns1', 'dns2', 'mx1', 'mx2', 'mx3', 'mx4',
            
            # Development
            'dev', 'development', 'test', 'testing', 'staging', 'stage',
            'prod', 'production', 'uat', 'qa', 'preprod', 'sandbox',
            'demo', 'poc', 'prototype', 'beta', 'alpha',
            
            # Services
            'api', 'api2', 'api3', 'mobile', 'm', 'app', 'application',
            'web', 'webservice', 'service', 'services', 'backend',
            'frontend', 'client', 'server', 'gateway', 'proxy',
            
            # Security
            'secure', 'security', 'auth', 'authentication', 'login',
            'signin', 'register', 'account', 'accounts', 'profile',
            'admin', 'administrator', 'sysadmin', 'root', 'superuser',
            'vpn', 'remote', 'ssh', 'telnet', 'rdp',
            
            # Content
            'blog', 'news', 'forum', 'forums', 'wiki', 'docs',
            'documentation', 'help', 'support', 'faq', 'knowledgebase',
            
            # Monitoring
            'status', 'monitor', 'monitoring', 'analytics', 'stats',
            'statistics', 'metrics', 'dashboard', 'grafana', 'kibana',
            
            # Cloud/Infrastructure
            'aws', 'azure', 'gcp', 'cloud', 'cdn', 'origin', 'edge',
            'static', 'assets', 'media', 'images', 'img', 'video',
            'stream', 'download', 'upload', 'files', 'file',
            
            # Databases
            'db', 'database', 'mysql', 'postgres', 'mongodb', 'redis',
            'elasticsearch', 'solr', 'couchdb', 'cassandra',
            
            # Version Control
            'git', 'github', 'gitlab', 'bitbucket', 'svn', 'cvs',
            
            # CI/CD
            'jenkins', 'teamcity', 'bamboo', 'travis', 'circleci',
            'gitlab-ci', 'drone', 'argo',
            
            # Project Management
            'jira', 'confluence', 'trello', 'asana', 'basecamp',
            
            # Communication
            'chat', 'slack', 'mattermost', 'rocketchat', 'discord',
            'teams', 'zoom', 'meet', 'webex',
            
            # E-commerce
            'shop', 'store', 'cart', 'checkout', 'payment', 'billing',
            'invoice', 'order', 'orders', 'product', 'products',
            
            # Social
            'social', 'facebook', 'twitter', 'linkedin', 'instagram',
            'youtube', 'tiktok', 'pinterest',
            
            # Geographic
            'us', 'uk', 'eu', 'de', 'fr', 'es', 'it', 'jp', 'cn', 'in',
            'au', 'ca', 'br', 'ru', 'sg', 'hk', 'tw', 'kr',
            
            # Common patterns
            'm', 'mobile', 'wap', 'i', 'iphone', 'android', 'tablet',
            'desktop', 'pc', 'mac', 'linux', 'windows',
            
            # Wildcards
            '*', 'wildcard', 'any', 'all', 'catchall',
            
            # Generic
            'new', 'old', 'temp', 'tmp', 'backup', 'archive', 'legacy',
            'v1', 'v2', 'v3', 'latest', 'current', 'previous',
            'internal', 'private', 'secret', 'hidden', 'restricted',
            'public', 'external', 'partner', 'client', 'customer',
            'employee', 'staff', 'hr', 'finance', 'legal', 'marketing',
            'sales', 'support', 'it', 'tech', 'engineering', 'ops',
            'devops', 'sre', 'qa', 'test', 'research', 'lab',
            'office', 'home', 'remote', 'vpn', 'wireless', 'wifi',
            'router', 'switch', 'firewall', 'proxy', 'loadbalancer',
            'cache', 'cdn', 'dns', 'dhcp', 'ntp', 'ldap', 'radius',
            'sso', 'oauth', 'saml', 'openid', 'jwt', 'token',
            'graphql', 'rest', 'soap', 'rpc', 'grpc', 'websocket',
            'wss', 'ws', 'tcp', 'udp', 'http', 'https', 'ftp', 'sftp',
            'ssh', 'telnet', 'rdp', 'vnc', 'smb', 'nfs', 'afp',
            'mysql', 'postgres', 'mongodb', 'redis', 'memcached',
            'elasticsearch', 'kibana', 'logstash', 'prometheus',
            'grafana', 'zabbix', 'nagios', 'icinga', 'sensu',
            'consul', 'etcd', 'zookeeper', 'kafka', 'rabbitmq',
            'activemq', 'redis', 'memcached', 'cassandra', 'hbase',
            'hadoop', 'spark', 'flink', 'storm', 'samza',
            'docker', 'kubernetes', 'k8s', 'openshift', 'rancher',
            'mesos', 'nomad', 'terraform', 'packer', 'vagrant',
            'ansible', 'puppet', 'chef', 'salt', 'cfengine',
            'jenkins', 'teamcity', 'bamboo', 'travis', 'circleci',
            'gitlab-ci', 'drone', 'argo', 'spinnaker', 'tekton',
            'flux', 'helm', 'kustomize', 'skaffold', 'tilt',
            'vault', 'consul', 'etcd', 'zookeeper', 'kafka',
            'rabbitmq', 'activemq', 'nats', 'nsq', 'zeromq',
            'redis', 'memcached', 'cassandra', 'hbase', 'hadoop',
            'spark', 'flink', 'storm', 'samza', 'beam',
            'airflow', 'luigi', 'dagster', 'prefect', 'kubeflow',
            'mlflow', 'tensorflow', 'pytorch', 'jupyter', 'zeppelin',
            'superset', 'metabase', 'redash', 'tableau', 'powerbi',
            'looker', 'mode', 'chartio', 'domo', 'qlik',
            'salesforce', 'hubspot', 'marketo', 'pardot', 'eloqua',
            'zoho', 'sugarcrm', 'vtiger', 'suitecrm', 'odoo',
            'wordpress', 'joomla', 'drupal', 'magento', 'prestashop',
            'shopify', 'woocommerce', 'opencart', 'oscommerce',
            'bigcommerce', 'volusion', 'ecwid', 'squarespace',
            'wix', 'weebly', 'webflow', 'bubble', 'adalo',
            'flutterflow', 'glide', 'retool', 'internal-tools',
            'airtable', 'coda', 'notion', 'confluence', 'sharepoint',
            'google-drive', 'dropbox', 'box', 'onedrive', 'nextcloud',
            'owncloud', 'seafile', 'pydio', 'syncthing', 'resilio',
            'utorrent', 'transmission', 'deluge', 'qbittorrent',
            'jellyfin', 'plex', 'emby', 'kodi', 'stremio',
            'sonarr', 'radarr', 'lidarr', 'jackett', 'prowlarr',
            'ombi', 'tautulli', 'organizr', 'home-assistant',
            'openhab', 'domoticz', 'homebridge', 'ioBroker',
            'node-red', 'grafana', 'prometheus', 'influxdb',
            'telegraf', 'collectd', 'statsd', 'graphite',
            'chronograf', 'kapacitor', 'alertmanager', 'thanos',
            'cortex', 'loki', 'tempo', 'jaeger', 'zipkin',
            'signoz', 'datadog', 'newrelic', 'appdynamics',
            'dynatrace', 'splunk', 'sumologic', 'loggly',
            'papertrail', 'logentries', 'logz.io', 'elastic',
            'azure-monitor', 'cloudwatch', 'stackdriver',
            'sentry', 'rollbar', 'bugsnag', 'airbrake',
            'honeybadger', 'raygun', 'crittercism', 'testfairy',
            'firebase', 'appcenter', 'codepush', 'fastlane',
            'bitrise', 'buddybuild', 'circleci', 'travis',
            'jenkins', 'teamcity', 'bamboo', 'codeship',
            'drone', 'semaphore', 'appveyor', 'wercker',
            'gitlab-ci', 'github-actions', 'azure-pipelines',
            'aws-codebuild', 'google-cloud-build', 'circleci',
            'travis', 'jenkins', 'teamcity', 'bamboo',
            'codeship', 'drone', 'semaphore', 'appveyor',
            'wercker', 'gitlab-ci', 'github-actions',
            'azure-pipelines', 'aws-codebuild', 'google-cloud-build'
        ]
        
        wordlists['common'] = common_subdomains
        
        # DNS Brute Force wordlist (aggressive mode)
        if self.aggressive:
            aggressive_subdomains = common_subdomains.copy()
            # Add permutations
            for prefix in self.common_prefixes:
                for suffix in self.common_suffixes:
                    aggressive_subdomains.append(f"{prefix}{suffix}")
                    aggressive_subdomains.append(f"{prefix}-{suffix}")
                    aggressive_subdomains.append(f"{suffix}{prefix}")
                    aggressive_subdomains.append(f"{suffix}-{prefix}")
            
            # Add numeric patterns
            for i in range(0, 10):
                aggressive_subdomains.append(f"test{i}")
                aggressive_subdomains.append(f"dev{i}")
                aggressive_subdomains.append(f"stg{i}")
                aggressive_subdomains.append(f"prod{i}")
                aggressive_subdomains.append(f"server{i}")
                aggressive_subdomains.append(f"node{i}")
                aggressive_subdomains.append(f"vm{i}")
                aggressive_subdomains.append(f"host{i}")
            
            wordlists['aggressive'] = aggressive_subdomains
        
        return wordlists
    
    async def check_subdomain_async(self, subdomain: str) -> bool:
        """Check if subdomain exists using async DNS resolution"""
        try:
            full_domain = f"{subdomain}.{self.domain}"
            resolver = dns.asyncresolver.Resolver()
            resolver.timeout = self.timeout
            resolver.lifetime = self.timeout
            
            # Try A record
            try:
                answers = await resolver.resolve(full_domain, 'A')
                if answers:
                    with self.lock:
                        if full_domain not in self.found_subdomains:
                            self.found_subdomains.add(full_domain)
                            self.stats['subdomains_found'] += 1
                            print(f"{Fore.GREEN}[+] Found: {Fore.WHITE}{full_domain}{Style.RESET_ALL}")
                    return True
            except:
                pass
            
            # Try CNAME record
            try:
                answers = await resolver.resolve(full_domain, 'CNAME')
                if answers:
                    with self.lock:
                        if full_domain not in self.found_subdomains:
                            self.found_subdomains.add(full_domain)
                            self.stats['subdomains_found'] += 1
                            print(f"{Fore.YELLOW}[+] Found (CNAME): {Fore.WHITE}{full_domain}{Style.RESET_ALL}")
                    return True
            except:
                pass
            
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[-] Error checking {subdomain}: {e}{Style.RESET_ALL}")
            self.stats['errors'] += 1
        
        return False
    
    def check_subdomain_http(self, subdomain: str) -> bool:
        """Check if subdomain is accessible via HTTP/HTTPS"""
        try:
            full_domain = f"{subdomain}.{self.domain}"
            urls = [
                f"http://{full_domain}",
                f"https://{full_domain}",
                f"http://{full_domain}:80",
                f"https://{full_domain}:443",
                f"http://{full_domain}:8080",
                f"https://{full_domain}:8443",
                f"http://{full_domain}:8000",
                f"https://{full_domain}:8443"
            ]
            
            for url in urls:
                try:
                    response = requests.get(
                        url, 
                        timeout=self.timeout,
                        allow_redirects=True,
                        verify=False,
                        headers={'User-Agent': 'Sub3fider/1.0'}
                    )
                    
                    if response.status_code < 400:  # 2xx or 3xx
                        with self.lock:
                            if full_domain not in self.found_subdomains:
                                self.found_subdomains.add(full_domain)
                                self.stats['subdomains_found'] += 1
                                print(f"{Fore.CYAN}[+] HTTP {response.status_code}: {Fore.WHITE}{full_domain}{Style.RESET_ALL}")
                                if self.verbose:
                                    print(f"    URL: {url}")
                                    print(f"    Title: {self.get_page_title(response.text)}")
                        return True
                        
                except requests.RequestException:
                    continue
                    
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[-] HTTP Error checking {subdomain}: {e}{Style.RESET_ALL}")
        
        return False
    
    def get_page_title(self, html: str) -> str:
        """Extract page title from HTML"""
        try:
            soup = BeautifulSoup(html, 'html.parser')
            title = soup.title.string if soup.title else "No title"
            return title.strip()[:50]
        except:
            return "No title"
    
    def dns_enumeration(self) -> Set[str]:
        """Perform DNS enumeration using various techniques"""
        print(f"{Fore.BLUE}[*] Starting DNS enumeration...{Style.RESET_ALL}")
        found = set()
        
        try:
            # Try different DNS record types
            record_types = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'SRV']
            
            for record_type in record_types:
                try:
                    answers = dns.resolver.resolve(self.domain, record_type)
                    for answer in answers:
                        if hasattr(answer, 'target'):
                            target = str(answer.target).rstrip('.')
                            if self.domain in target:
                                found.add(target)
                                print(f"{Fore.GREEN}[+] DNS {record_type}: {Fore.WHITE}{target}{Style.RESET_ALL}")
                        elif hasattr(answer, 'exchange'):
                            exchange = str(answer.exchange).rstrip('.')
                            if self.domain in exchange:
                                found.add(exchange)
                                print(f"{Fore.GREEN}[+] DNS {record_type}: {Fore.WHITE}{exchange}{Style.RESET_ALL}")
                        else:
                            answer_str = str(answer).rstrip('.')
                            if self.domain in answer_str:
                                found.add(answer_str)
                                print(f"{Fore.GREEN}[+] DNS {record_type}: {Fore.WHITE}{answer_str}{Style.RESET_ALL}")
                except:
                    continue
                    
        except Exception as e:
            print(f"{Fore.RED}[-] DNS enumeration error: {e}{Style.RESET_ALL}")
        
        return found
    
    async def dns_bruteforce_async(self) -> Set[str]:
        """Brute force subdomains using DNS"""
        print(f"{Fore.BLUE}[*] Starting DNS brute force...{Style.RESET_ALL}")
        
        wordlist = self.wordlists['aggressive'] if self.aggressive else self.wordlists['common']
        
        # Limit wordlist size for reasonable scanning
        if not self.aggressive:
            wordlist = wordlist[:1000]  # First 1000 entries for normal mode
        
        tasks = []
        for subdomain in wordlist:
            if self.stop_event.is_set():
                break
            task = asyncio.create_task(self.check_subdomain_async(subdomain))
            tasks.append(task)
            
            # Control concurrency
            if len(tasks) >= self.threads:
                await asyncio.gather(*tasks)
                tasks = []
        
        # Wait for remaining tasks
        if tasks:
            await asyncio.gather(*tasks)
        
        return self.found_subdomains
    
    def certificate_transparency(self) -> Set[str]:
        """Find subdomains from Certificate Transparency logs"""
        print(f"{Fore.BLUE}[*] Checking Certificate Transparency logs...{Style.RESET_ALL}")
        found = set()
        
        ct_sources = [
            f"https://crt.sh/?q=%.{self.domain}&output=json",
            f"https://api.certspotter.com/v1/issuances?domain={self.domain}&include_subdomains=true&expand=dns_names",
            f"https://tls.bufferover.run/dns?q=.{self.domain}",
            f"https://dns.bufferover.run/dns?q=.{self.domain}",
        ]
        
        for source in ct_sources:
            try:
                response = requests.get(source, timeout=self.timeout)
                if response.status_code == 200:
                    data = response.json()
                    
                    if isinstance(data, list):
                        for item in data:
                            if 'name_value' in item:
                                names = item['name_value'].split('\n')
                                for name in names:
                                    if self.domain in name:
                                        found.add(name.strip())
                            elif 'dns_names' in item:
                                for name in item['dns_names']:
                                    if self.domain in name:
                                        found.add(name)
                            elif 'FDNS' in str(item):  # Bufferover format
                                for line in str(item).split(','):
                                    if self.domain in line:
                                        found.add(line.split(',')[1] if ',' in line else line)
                    elif isinstance(data, dict):
                        # Handle different JSON structures
                        pass
                        
            except Exception as e:
                if self.verbose:
                    print(f"{Fore.RED}[-] CT error ({source}): {e}{Style.RESET_ALL}")
        
        return found
    
    def search_engines(self) -> Set[str]:
        """Find subdomains from search engines"""
        print(f"{Fore.BLUE}[*] Searching search engines...{Style.RESET_ALL}")
        found = set()
        
        search_queries = [
            f"site:*.{self.domain}",
            f"inurl:{self.domain}",
            f"*.{self.domain}"
        ]
        
        # Google dorking simulation (using public APIs if available)
        # Note: Actual Google search requires API key
        # This is a placeholder for the concept
        
        # Use duckduckgo html scraping (simplified)
        try:
            url = f"https://duckduckgo.com/html/?q=site:{self.domain}"
            response = requests.get(url, timeout=self.timeout)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # Extract links
            for link in soup.find_all('a', href=True):
                href = link['href']
                if self.domain in href:
                    parsed = urlparse(href)
                    if parsed.netloc:
                        found.add(parsed.netloc)
                        
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[-] Search engine error: {e}{Style.RESET_ALL}")
        
        return found
    
    def dns_zone_transfer(self) -> Set[str]:
        """Attempt DNS zone transfer"""
        print(f"{Fore.BLUE}[*] Attempting DNS zone transfer...{Style.RESET_ALL}")
        found = set()
        
        try:
            # Get nameservers
            answers = dns.resolver.resolve(self.domain, 'NS')
            nameservers = [str(ns.target).rstrip('.') for ns in answers]
            
            for ns in nameservers:
                try:
                    # Try zone transfer
                    zone = dns.zone.from_xfr(dns.query.xfr(ns, self.domain))
                    if zone:
                        for name in zone.nodes.keys():
                            full_domain = f"{name}.{self.domain}"
                            found.add(full_domain)
                            print(f"{Fore.GREEN}[+] Zone transfer from {ns}: {Fore.WHITE}{full_domain}{Style.RESET_ALL}")
                except:
                    continue
                    
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[-] Zone transfer error: {e}{Style.RESET_ALL}")
        
        return found
    
    def reverse_dns_lookup(self, ip_range: str = None) -> Set[str]:
        """Perform reverse DNS lookup on IP ranges"""
        print(f"{Fore.BLUE}[*] Performing reverse DNS lookup...{Style.RESET_ALL}")
        found = set()
        
        # Common IP ranges to check
        ip_ranges = []
        
        # Get target IP first
        try:
            target_ip = socket.gethostbyname(self.domain)
            # Generate nearby IPs
            base_ip = '.'.join(target_ip.split('.')[:3])
            for i in range(1, 255):
                ip_ranges.append(f"{base_ip}.{i}")
        except:
            pass
        
        # Add common cloud IP ranges
        cloud_ranges = [
            # AWS
            '52.', '54.', '18.', '35.', '13.',
            # Google Cloud
            '8.', '34.', '104.', '108.', '142.',
            # Azure
            '13.', '20.', '23.', '40.', '52.', '104.',
            # Cloudflare
            '103.', '104.', '108.', '141.', '162.', '172.', '173.',
            '188.', '190.', '197.', '198.',
        ]
        
        ip_ranges.extend(cloud_ranges)
        
        def reverse_lookup(ip: str):
            try:
                hostname = socket.gethostbyaddr(ip)[0]
                if self.domain in hostname:
                    found.add(hostname)
                    print(f"{Fore.GREEN}[+] Reverse DNS: {Fore.WHITE}{hostname} ({ip}){Style.RESET_ALL}")
            except:
                pass
        
        # Use thread pool for reverse DNS
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = []
            for ip_pattern in ip_ranges:
                if '.' in ip_pattern and ip_pattern.endswith('.'):
                    # Handle IP patterns
                    for i in range(1, 255):
                        ip = f"{ip_pattern}{i}"
                        futures.append(executor.submit(reverse_lookup, ip))
            
            # Wait for completion
            for future in as_completed(futures):
                pass
        
        return found
    
    def passive_dns(self) -> Set[str]:
        """Query passive DNS databases"""
        print(f"{Fore.BLUE}[*] Querying passive DNS databases...{Style.RESET_ALL}")
        found = set()
        
        passive_sources = [
            f"https://api.sublist3r.com/search.php?domain={self.domain}",
            f"https://www.virustotal.com/vtapi/v2/domain/report?apikey=YOUR_KEY&domain={self.domain}",
            f"https://otx.alienvault.com/api/v1/indicators/domain/{self.domain}/passive_dns",
            f"https://urlscan.io/api/v1/search/?q=domain:{self.domain}",
            f"https://api.securitytrails.com/v1/domain/{self.domain}/subdomains",
        ]
        
        for source in passive_sources:
            try:
                response = requests.get(source, timeout=self.timeout)
                if response.status_code == 200:
                    data = response.json()
                    
                    # Parse different API formats
                    if 'subdomains' in data:
                        for sub in data['subdomains']:
                            found.add(f"{sub}.{self.domain}")
                    elif 'passive_dns' in data:
                        for entry in data['passive_dns']:
                            if 'hostname' in entry:
                                found.add(entry['hostname'])
                    elif isinstance(data, list):
                        for item in data:
                            if isinstance(item, str) and self.domain in item:
                                found.add(item)
                                
            except Exception as e:
                if self.verbose:
                    print(f"{Fore.RED}[-] Passive DNS error ({source}): {e}{Style.RESET_ALL}")
        
        return found
    
    def permutations_and_alterations(self) -> Set[str]:
        """Generate subdomain permutations and alterations"""
        print(f"{Fore.BLUE}[*] Generating permutations and alterations...{Style.RESET_ALL}")
        found = set()
        
        # Get existing subdomains first
        existing_subs = list(self.found_subdomains)
        
        # Generate permutations
        for subdomain in existing_subs:
            base = subdomain.replace(f".{self.domain}", "")
            
            # Common alterations
            alterations = [
                # Add prefixes/suffixes
                *[f"{prefix}{base}" for prefix in self.common_prefixes],
                *[f"{base}{suffix}" for suffix in self.common_suffixes],
                *[f"{prefix}{base}{suffix}" for prefix in self.common_prefixes for suffix in self.common_suffixes],
                
                # Replace/remove characters
                base.replace('-', '').replace('_', ''),
                base.replace('dev', 'development').replace('prod', 'production'),
                base.replace('test', 'testing').replace('stage', 'staging'),
                
                # Add numbers
                *[f"{base}{i}" for i in range(0, 10)],
                *[f"{base}-{i}" for i in range(0, 10)],
                *[f"{base}_{i}" for i in range(0, 10)],
                
                # Common typos
                *[f"{base}{char}" for char in ['s', 'es', 'ing', 'ed']],
            ]
            
            # Check each alteration
            for alt in set(alterations):  # Remove duplicates
                full_domain = f"{alt}.{self.domain}"
                try:
                    # Quick DNS check
                    socket.gethostbyname(full_domain)
                    found.add(full_domain)
                    print(f"{Fore.MAGENTA}[+] Permutation: {Fore.WHITE}{full_domain}{Style.RESET_ALL}")
                except:
                    continue
        
        return found
    
    def http_bruteforce(self) -> Set[str]:
        """Brute force subdomains via HTTP requests"""
        print(f"{Fore.BLUE}[*] Starting HTTP brute force...{Style.RESET_ALL}")
        
        wordlist = self.wordlists['aggressive'] if self.aggressive else self.wordlists['common']
        
        # Limit for HTTP brute force
        if not self.aggressive:
            wordlist = wordlist[:500]
        
        found = set()
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(self.check_subdomain_http, sub): sub for sub in wordlist}
            
            for future in as_completed(futures):
                sub = futures[future]
                try:
                    if future.result():
                        found.add(f"{sub}.{self.domain}")
                except Exception as e:
                    if self.verbose:
                        print(f"{Fore.RED}[-] HTTP brute force error for {sub}: {e}{Style.RESET_ALL}")
        
        return found
    
    def google_analytics_search(self) -> Set[str]:
        """Search for subdomains using Google Analytics IDs"""
        print(f"{Fore.BLUE}[*] Searching for Google Analytics IDs...{Style.RESET_ALL}")
        found = set()
        
        # This is a conceptual implementation
        # Actual implementation would require:
        # 1. Finding GA IDs associated with the domain
        # 2. Searching for other sites using the same GA ID
        
        return found
    
    def github_recon(self) -> Set[str]:
        """Search GitHub for subdomains in code repositories"""
        print(f"{Fore.BLUE}[*] Searching GitHub for subdomains...{Style.RESET_ALL}")
        found = set()
        
        github_searches = [
            f"https://api.github.com/search/code?q={self.domain}+in:file",
            f"https://api.github.com/search/code?q=*.{self.domain}+in:file",
            f"https://api.github.com/search/code?q=subdomain+{self.domain}+in:file",
        ]
        
        for search_url in github_searches:
            try:
                response = requests.get(
                    search_url, 
                    timeout=self.timeout,
                    headers={'Accept': 'application/vnd.github.v3+json'}
                )
                
                if response.status_code == 200:
                    data = response.json()
                    if 'items' in data:
                        for item in data['items']:
                            # Extract URLs from code
                            text = item.get('text', '')
                            # Simple regex for URLs
                            urls = re.findall(r'https?://[^\s<>"]+|www\.[^\s<>"]+', text)
                            for url in urls:
                                if self.domain in url:
                                    parsed = urlparse(url)
                                    if parsed.netloc:
                                        found.add(parsed.netloc)
                                        
            except Exception as e:
                if self.verbose:
                    print(f"{Fore.RED}[-] GitHub search error: {e}{Style.RESET_ALL}")
        
        return found
    
    def wayback_machine(self) -> Set[str]:
        """Get subdomains from Wayback Machine"""
        print(f"{Fore.BLUE}[*] Checking Wayback Machine...{Style.RESET_ALL}")
        found = set()
        
        try:
            url = f"http://web.archive.org/cdx/search/cdx?url=*.{self.domain}/*&output=json&fl=original&collapse=urlkey"
            response = requests.get(url, timeout=self.timeout)
            
            if response.status_code == 200:
                data = response.json()
                for item in data:
                    if isinstance(item, list) and len(item) > 0:
                        url_str = item[0]
                        parsed = urlparse(url_str)
                        if parsed.netloc and self.domain in parsed.netloc:
                            found.add(parsed.netloc)
                            
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[-] Wayback Machine error: {e}{Style.RESET_ALL}")
        
        return found
    
    def shodan_search(self) -> Set[str]:
        """Search Shodan for subdomains"""
        print(f"{Fore.BLUE}[*] Searching Shodan...{Style.RESET_ALL}")
        found = set()
        
        # Note: Requires Shodan API key
        # This is a placeholder implementation
        shodan_query = f"hostname:.{self.domain}"
        
        # If API key is available
        api_key = os.getenv('SHODAN_API_KEY')
        if api_key:
            try:
                url = f"https://api.shodan.io/shodan/host/search?key={api_key}&query={shodan_query}"
                response = requests.get(url, timeout=self.timeout)
                
                if response.status_code == 200:
                    data = response.json()
                    if 'matches' in data:
                        for match in data['matches']:
                            if 'hostnames' in match:
                                for hostname in match['hostnames']:
                                    if self.domain in hostname:
                                        found.add(hostname)
                                        
            except Exception as e:
                if self.verbose:
                    print(f"{Fore.RED}[-] Shodan error: {e}{Style.RESET_ALL}")
        else:
            if self.verbose:
                print(f"{Fore.YELLOW}[!] Shodan API key not found. Skipping.{Style.RESET_ALL}")
        
        return found
    
    def run_all_checks(self) -> Set[str]:
        """Run all subdomain enumeration methods"""
        all_found = set()
        
        # Store methods and their functions
        methods = [
            ('DNS Enumeration', self.dns_enumeration),
            ('Certificate Transparency', self.certificate_transparency),
            ('Passive DNS', self.passive_dns),
            ('Wayback Machine', self.wayback_machine),
            ('Search Engines', self.search_engines),
            ('GitHub Recon', self.github_recon),
            ('DNS Zone Transfer', self.dns_zone_transfer),
            ('Reverse DNS', self.reverse_dns_lookup),
        ]
        
        # Run synchronous methods
        for name, method in methods:
            try:
                print(f"{Fore.CYAN}[*] Running: {name}{Style.RESET_ALL}")
                found = method()
                all_found.update(found)
                self.stats['methods_used'].append(name)
                
                if found:
                    print(f"{Fore.GREEN}[+] {name} found {len(found)} subdomains{Style.RESET_ALL}")
                else:
                    print(f"{Fore.YELLOW}[-] {name} found 0 subdomains{Style.RESET_ALL}")
                    
            except Exception as e:
                print(f"{Fore.RED}[-] Error in {name}: {e}{Style.RESET_ALL}")
                self.stats['errors'] += 1
        
        # Run async DNS brute force
        try:
            print(f"{Fore.CYAN}[*] Running: Async DNS Brute Force{Style.RESET_ALL}")
            asyncio.run(self.dns_bruteforce_async())
            all_found.update(self.found_subdomains)
            self.stats['methods_used'].append('Async DNS Brute Force')
            
            if self.found_subdomains:
                print(f"{Fore.GREEN}[+] Async DNS Brute Force found {len(self.found_subdomains)} subdomains{Style.RESET_ALL}")
                
        except Exception as e:
            print(f"{Fore.RED}[-] Error in Async DNS Brute Force: {e}{Style.RESET_ALL}")
            self.stats['errors'] += 1
        
        # Run HTTP brute force
        if self.aggressive:
            try:
                print(f"{Fore.CYAN}[*] Running: HTTP Brute Force{Style.RESET_ALL}")
                http_found = self.http_bruteforce()
                all_found.update(http_found)
                self.stats['methods_used'].append('HTTP Brute Force')
                
                if http_found:
                    print(f"{Fore.GREEN}[+] HTTP Brute Force found {len(http_found)} subdomains{Style.RESET_ALL}")
                    
            except Exception as e:
                print(f"{Fore.RED}[-] Error in HTTP Brute Force: {e}{Style.RESET_ALL}")
                self.stats['errors'] += 1
        
        # Run permutations
        if self.aggressive and all_found:
            try:
                print(f"{Fore.CYAN}[*] Running: Permutations and Alterations{Style.RESET_ALL}")
                perm_found = self.permutations_and_alterations()
                all_found.update(perm_found)
                self.stats['methods_used'].append('Permutations')
                
                if perm_found:
                    print(f"{Fore.GREEN}[+] Permutations found {len(perm_found)} subdomains{Style.RESET_ALL}")
                    
            except Exception as e:
                print(f"{Fore.RED}[-] Error in Permutations: {e}{Style.RESET_ALL}")
                self.stats['errors'] += 1
        
        return all_found
    
    def save_results(self, subdomains: Set[str]):
        """Save results to output file"""
        if not self.output_file:
            return
        
        subdomains = sorted(subdomains)
        
        # Save as text file
        with open(self.output_file, 'w') as f:
            f.write(f"# Sub3fider Results for {self.domain}\n")
            f.write(f"# Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"# Total subdomains found: {len(subdomains)}\n")
            f.write(f"# Methods used: {', '.join(self.stats['methods_used'])}\n")
            f.write("#" * 50 + "\n\n")
            
            for subdomain in subdomains:
                f.write(f"{subdomain}\n")
        
        # Also save as JSON
        json_file = self.output_file.replace('.txt', '.json')
        if not json_file.endswith('.json'):
            json_file += '.json'
        
        result_data = {
            'domain': self.domain,
            'timestamp': datetime.now().isoformat(),
            'total_subdomains': len(subdomains),
            'subdomains': list(subdomains),
            'methods_used': self.stats['methods_used'],
            'statistics': self.stats
        }
        
        with open(json_file, 'w') as f:
            json.dump(result_data, f, indent=2)
        
        print(f"{Fore.GREEN}[+] Results saved to:{Style.RESET_ALL}")
        print(f"    Text: {self.output_file}")
        print(f"    JSON: {json_file}")
    
    def print_statistics(self):
        """Print scanning statistics"""
        elapsed = time.time() - self.stats['start_time']
        
        print(f"\n{Fore.CYAN}┌─────────────────────────────────────────────┐{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│              SCAN STATISTICS               │{Style.RESET_ALL}")
        print(f"{Fore.CYAN}├─────────────────────────────────────────────┤{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│ {Fore.WHITE}Total subdomains found:{Fore.GREEN} {self.stats['subdomains_found']:>20} {Fore.CYAN}│{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│ {Fore.WHITE}Methods used:{Fore.YELLOW} {len(self.stats['methods_used']):>28} {Fore.CYAN}│{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│ {Fore.WHITE}Errors encountered:{Fore.RED} {self.stats['errors']:>20} {Fore.CYAN}│{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│ {Fore.WHITE}Time elapsed:{Fore.CYAN} {elapsed:>27.2f}s {Fore.CYAN}│{Style.RESET_ALL}")
        print(f"{Fore.CYAN}└─────────────────────────────────────────────┘{Style.RESET_ALL}")
        
        if self.stats['methods_used']:
            print(f"\n{Fore.CYAN}[*] Methods used:{Style.RESET_ALL}")
            for method in self.stats['methods_used']:
                print(f"    {Fore.GREEN}✓{Style.RESET_ALL} {method}")
        
        print()

def signal_handler(signum, frame):
    """Handle Ctrl+C interrupt"""
    print(f"\n{Fore.YELLOW}[!] Interrupted by user. Stopping...{Style.RESET_ALL}")
    sys.exit(0)

def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='SUB3FIDER - Advanced Subdomain Enumeration Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  %(prog)s example.com
  %(prog)s example.com -o results.txt -t 200 -v
  %(prog)s example.com -a -o aggressive_scan.txt
  %(prog)s example.com --all -o complete_scan.txt
        '''
    )
    
    parser.add_argument('domain', help='Target domain to enumerate')
    parser.add_argument('-o', '--output', help='Output file to save results')
    parser.add_argument('-t', '--threads', type=int, default=100,
                       help='Number of threads (default: 100)')
    parser.add_argument('-T', '--timeout', type=int, default=10,
                       help='Timeout in seconds (default: 10)')
    parser.add_argument('-v', '--verbose', action='store_true',
                       help='Enable verbose output')
    parser.add_argument('-a', '--aggressive', action='store_true',
                       help='Enable aggressive scanning (more wordlists, permutations)')
    parser.add_argument('--all', action='store_true',
                       help='Enable all enumeration methods (most comprehensive)')
    parser.add_argument('--no-color', action='store_true',
                       help='Disable colored output')
    
    args = parser.parse_args()
    
    # Handle Ctrl+C
    signal.signal(signal.SIGINT, signal_handler)
    
    # Disable colors if requested
    if args.no_color:
        global Fore, Style
        Fore = Style = type('obj', (object,), {'__getattr__': lambda *args: ''})()
    
    # Set aggressive mode if --all is used
    if args.all:
        args.aggressive = True
    
    # Generate output filename if not provided
    if not args.output:
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        args.output = f"sub3fider_{args.domain}_{timestamp}.txt"
    
    # Create tool instance
    tool = Sub3fider(
        domain=args.domain,
        output_file=args.output,
        threads=args.threads,
        timeout=args.timeout,
        verbose=args.verbose,
        aggressive=args.aggressive
    )
    
    # Run all checks
    try:
        subdomains = tool.run_all_checks()
        
        # Print unique subdomains
        unique_subdomains = sorted(subdomains)
        
        print(f"\n{Fore.CYAN}┌─────────────────────────────────────────────┐{Style.RESET_ALL}")
        print(f"{Fore.CYAN}│           ENUMERATION COMPLETE              │{Style.RESET_ALL}")
        print(f"{Fore.CYAN}└─────────────────────────────────────────────┘{Style.RESET_ALL}")
        
        if unique_subdomains:
            print(f"\n{Fore.GREEN}[+] Found {len(unique_subdomains)} unique subdomains:{Style.RESET_ALL}")
            for i, subdomain in enumerate(unique_subdomains, 1):
                print(f"  {i:3}. {subdomain}")
        else:
            print(f"\n{Fore.YELLOW}[-] No subdomains found.{Style.RESET_ALL}")
        
        # Save results
        tool.save_results(subdomains)
        
        # Print statistics
        tool.print_statistics()
        
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Scan interrupted by user.{Style.RESET_ALL}")
    except Exception as e:
        print(f"\n{Fore.RED}[!] Unexpected error: {e}{Style.RESET_ALL}")
        import traceback
        if args.verbose:
            traceback.print_exc()

if __name__ == '__main__':

    main()
