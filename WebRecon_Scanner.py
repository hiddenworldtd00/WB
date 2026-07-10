#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
WebRecon Scanner - Outil de Reconnaissance Web Avancé
Développé par HiddenWorld Communauté Tchadienne

Usage éducatif uniquement - Auditez vos propres systèmes
"""

import re
import os
import sys
import json
import time
import base64
import hashlib
import argparse
import subprocess
import urllib.parse
from urllib.parse import urljoin, urlparse
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    import requests
    from bs4 import BeautifulSoup
except ImportError:
    print("[!] Installez: pip install requests beautifulsoup4")
    sys.exit(1)

# Couleurs ANSI
class C:
    R = '\033[91m'; G = '\033[92m'; Y = '\033[93m'
    B = '\033[94m'; M = '\033[95m'; C = '\033[96m'
    W = '\033[97m'; D = '\033[90m'; RST = '\033[0m'
    BOLD = '\033[1m'; DIM = '\033[2m'

def banner():
    print(f"""
{C.BOLD}{C.G}
 _    _      _ _         _____                      
| |  | |    | | |       /  ___|                     
| |  | | ___| | | ___   \ `--.  ___ ___  _ __   ___ 
| |/\| |/ _ \ | |/ _ \   `--. \/ __/ _ \| '_ \ / _ \\
\  /\  /  __/ | | (_) | /\__/ / (_| (_) | | | |  __/
 \/  \/ \___|_|_|\___/  \____/ \___\___/|_| |_|\___|
{C.C}      WebRecon Scanner - Reconnaissance Web Avancée
      Développé par HiddenWorld Communauté Tchadienne{C.RST}
""")

def log(msg, level="INFO"):
    t = datetime.now().strftime("%H:%M:%S")
    colors = {"INFO": C.C, "WARN": C.Y, "ERROR": C.R, "SUCCESS": C.G, "FIND": C.M}
    print(f"{C.D}[{t}]{C.RST} {colors.get(level, C.W)}{level:8}{C.RST} {msg}")

class WebRecon:
    def __init__(self, target, threads=20):
        self.target = target if target.startswith('http') else f'https://{target}'
        self.domain = urlparse(self.target).netloc
        self.base = f"{urlparse(self.target).scheme}://{self.domain}"
        self.threads = threads
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36'
        })
        self.results = {
            'target': self.target,
            'scan_time': datetime.now().isoformat(),
            'endpoints': [],
            'api_keys': [],
            'tokens': [],
            'env_vars': [],
            'firebase': [],
            'oauth': [],
            'aws_keys': [],
            'jwt': [],
            'secrets': [],
            'subdomains': [],
            'tech_stack': [],
            'directories': [],
            'js_files': [],
            'forms': [],
            'headers': {},
            'cookies': [],
            'emails': [],
            'ips': [],
            'comments': [],
            'backup_files': [],
            'cors': None,
            'ssl': None,
            'dns': {},
            'whois': None,
        }
        self.visited = set()
        self.wordlist = [
            'admin', 'api', 'v1', 'v2', 'graphql', 'rest', 'swagger',
            'docs', 'debug', 'test', 'dev', 'staging', 'beta',
            'config', 'env', 'backup', 'db', 'database', 'sql',
            'login', 'auth', 'oauth', 'token', 'jwt', 'session',
            'users', 'user', 'account', 'accounts', 'profile',
            'upload', 'files', 'file', 'download', 'export',
            'internal', 'private', 'secret', 'hidden', 'panel',
            'dashboard', 'manage', 'console', 'shell', 'exec',
            'wp-admin', 'wp-content', 'wp-includes',
            '.env', '.git', '.svn', '.htaccess', 'robots.txt',
            'sitemap.xml', 'crossdomain.xml', 'phpinfo.php',
            'server-status', 'actuator', 'health', 'metrics',
            'api-docs', 'openapi.json', 'swagger.json',
            'graphql', 'subscriptions', 'ws', 'websocket',
            'webhooks', 'callbacks', 'integrations',
            'firebase', 'firestore', 'realtime', 'storage',
            'analytics', 'crashlytics', 'performance',
            'payments', 'billing', 'invoice', 'subscription',
            'notifications', 'messaging', 'push',
            'search', 'elastic', 'solr', 'redis',
            'cache', 'cdn', 'static', 'assets', 'media',
            'temp', 'tmp', 'logs', 'log', 'error',
            'migrate', 'migration', 'seed', 'fixture',
            'docker', 'kubernetes', 'k8s', 'helm',
            'terraform', 'ansible', 'puppet', 'chef',
            'jenkins', 'gitlab', 'github', 'bitbucket',
            'sonar', 'nexus', 'artifactory', 'registry',
            'prometheus', 'grafana', 'kibana', 'elk',
            'jaeger', 'zipkin', 'tracing', 'observability',
            'feature-flags', 'experiments', 'ab-test',
        ]
        self.extensions = ['', '.json', '.xml', '.yaml', '.yml', '.txt', '.bak', '.old', '.swp', '.zip', '.tar.gz', '.sql', '.db', '.log']

    def fetch(self, url, method='GET', data=None, headers=None, allow_redirects=True):
        try:
            kwargs = {'timeout': 15, 'allow_redirects': allow_redirects, 'verify': False}
            if headers:
                kwargs['headers'] = headers
            if data:
                kwargs['data'] = data
            if method == 'GET':
                return self.session.get(url, **kwargs)
            elif method == 'POST':
                return self.session.post(url, **kwargs)
            elif method == 'OPTIONS':
                return self.session.options(url, **kwargs)
            return self.session.request(method, url, **kwargs)
        except Exception as e:
            return None

    def add_endpoint(self, url, method='GET', status=None, title=None, tech=None):
        ep = {'url': url, 'method': method, 'status': status, 'title': title, 'tech': tech}
        if ep not in self.results['endpoints']:
            self.results['endpoints'].append(ep)

    def crawl_page(self, url):
        if url in self.visited or len(self.visited) > 200:
            return
        self.visited.add(url)
        resp = self.fetch(url)
        if not resp:
            return
        self.add_endpoint(url, 'GET', resp.status_code)
        # Extract links
        try:
            soup = BeautifulSoup(resp.text, 'html.parser')
            title = soup.title.string.strip() if soup.title else None
            for ep in self.results['endpoints']:
                if ep['url'] == url:
                    ep['title'] = title
            for tag in soup.find_all(['a', 'link', 'script', 'img', 'form']):
                href = tag.get('href') or tag.get('src') or tag.get('action')
                if href:
                    full = urljoin(url, href)
                    if self.domain in full and full not in self.visited:
                        self.crawl_page(full)
            # Extract forms
            for form in soup.find_all('form'):
                action = urljoin(url, form.get('action', ''))
                method = form.get('method', 'GET').upper()
                inputs = []
                for inp in form.find_all(['input', 'textarea', 'select']):
                    inputs.append({'name': inp.get('name'), 'type': inp.get('type'), 'id': inp.get('id')})
                self.results['forms'].append({'action': action, 'method': method, 'inputs': inputs})
                self.add_endpoint(action, method)
            # Extract comments
            for comment in soup.find_all(string=lambda t: isinstance(t, type(soup.string)) and hasattr(t, 'string')):
                if comment and len(str(comment)) > 10:
                    self.results['comments'].append(str(comment)[:200])
        except Exception:
            pass
        # Extract from JS
        self.extract_secrets(resp.text, url)
        self.extract_endpoints_from_js(resp.text, url)

    def extract_secrets(self, text, source):
        patterns = {
            'api_keys': [
                (r'[\s"\']*api[_-]?key[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-]{16,80})', 'API Key'),
                (r'[\s"\']*api[_-]?secret[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-]{16,80})', 'API Secret'),
                (r'sk-[a-zA-Z0-9]{48}', 'OpenAI API Key'),
                (r'pk-[a-zA-Z0-9]{48}', 'OpenAI Publishable Key'),
                (r'[\s"\']*x-api-key[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-]{16,80})', 'X-API-Key'),
                (r'[\s"\']*api[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-]{16,80})', 'API Token'),
            ],
            'aws_keys': [
                (r'AKIA[0-9A-Z]{16}', 'AWS Access Key ID'),
                (r'[\s"\']*aws[_-]?secret[_-]?access[_-]?key[\s"\']*[:=][\s"\']*([a-zA-Z0-9/+=]{40})', 'AWS Secret Key'),
                (r'[\s"\']*aws[_-]?session[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9/+=]{16,})', 'AWS Session Token'),
            ],
            'firebase': [
                (r'[\s"\']*apiKey[\s"\']*[:=][\s"\']*([a-zA-Z0-9_-]{39})', 'Firebase API Key'),
                (r'[\s"\']*authDomain[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]+\.firebaseapp\.com)', 'Firebase Auth Domain'),
                (r'[\s"\']*databaseURL[\s"\']*[:=][\s"\']*(https://[a-zA-Z0-9_-]+\.firebaseio\.com)', 'Firebase Database URL'),
                (r'[\s"\']*projectId[\s"\']*[:=][\s"\']*([a-zA-Z0-9_-]+)', 'Firebase Project ID'),
                (r'[\s"\']*storageBucket[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]+\.appspot\.com)', 'Firebase Storage Bucket'),
                (r'[\s"\']*messagingSenderId[\s"\']*[:=][\s"\']*([0-9]+)', 'Firebase Messaging Sender ID'),
                (r'[\s"\']*appId[\s"\']*[:=][\s"\']*([0-9:]+)', 'Firebase App ID'),
                (r'[\s"\']*measurementId[\s"\']*[:=][\s"\']*([A-Z]-[A-Z0-9]+)', 'Firebase Measurement ID'),
            ],
            'oauth': [
                (r'[\s"\']*client[_-]?id[\s"\']*[:=][\s"\']*([0-9]+-[a-zA-Z0-9_]+\.apps\.googleusercontent\.com)', 'Google OAuth Client ID'),
                (r'[\s"\']*client[_-]?secret[\s"\']*[:=][\s"\']*([a-zA-Z0-9_-]{24})', 'OAuth Client Secret'),
                (r'[\s"\']*oauth[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]{20,})', 'OAuth Token'),
                (r'[\s"\']*access[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]{20,})', 'Access Token'),
                (r'[\s"\']*refresh[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]{20,})', 'Refresh Token'),
            ],
            'jwt': [
                (r'eyJ[a-zA-Z0-9_-]*\.eyJ[a-zA-Z0-9_-]*\.[a-zA-Z0-9_-]*', 'JWT Token'),
            ],
            'tokens': [
                (r'[\s"\']*bearer[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]{20,})', 'Bearer Token'),
                (r'[\s"\']*token[\s"\']*[:=][\s"\']*([a-zA-Z0-9_.-]{20,})', 'Generic Token'),
                (r'ghp_[a-zA-Z0-9]{36}', 'GitHub Personal Token'),
                (r'gho_[a-zA-Z0-9]{36}', 'GitHub OAuth Token'),
                (r'ghu_[a-zA-Z0-9]{36}', 'GitHub User Token'),
                (r'ghs_[a-zA-Z0-9]{36}', 'GitHub Server Token'),
                (r'ghr_[a-zA-Z0-9]{36}', 'GitHub Refresh Token'),
                (r'slk\.[-_a-zA-Z0-9]{40,}', 'Slack Token'),
                (r'xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*', 'Slack OAuth'),
                (r'sk_live_[0-9a-zA-Z]{24,}', 'Stripe Live Key'),
                (r'sk_test_[0-9a-zA-Z]{24,}', 'Stripe Test Key'),
                (r'pk_live_[0-9a-zA-Z]{24,}', 'Stripe Publishable Key'),
                (r'twilio_[a-zA-Z0-9_]{32}', 'Twilio API Key'),
                (r'[\s"\']*auth[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9]{32,})', 'Auth Token'),
                (r'[\s"\']*session[_-]?token[\s"\']*[:=][\s"\']*([a-zA-Z0-9]{32,})', 'Session Token'),
            ],
            'env_vars': [
                (r'[\s"\']*DATABASE_URL[\s"\']*[:=][\s"\']*([a-zA-Z0-9:/@._-]+)', 'DATABASE_URL'),
                (r'[\s"\']*REDIS_URL[\s"\']*[:=][\s"\']*([a-zA-Z0-9:/@._-]+)', 'REDIS_URL'),
                (r'[\s"\']*MONGO_URI[\s"\']*[:=][\s"\']*([a-zA-Z0-9:/@._-]+)', 'MONGO_URI'),
                (r'[\s"\']*SECRET_KEY[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-]{16,})', 'SECRET_KEY'),
                (r'[\s"\']*PRIVATE_KEY[\s"\']*[:=][\s"\']*([a-zA-Z0-9/+=\n\r]{100,})', 'PRIVATE_KEY'),
                (r'[\s"\']*PASSWORD[\s"\']*[:=][\s"\']*([^\s"\']{8,})', 'PASSWORD'),
                (r'[\s"\']*SMTP[_-]?PASSWORD[\s"\']*[:=][\s"\']*([^\s"\']{8,})', 'SMTP Password'),
                (r'[\s"\']*DB[_-]?PASSWORD[\s"\']*[:=][\s"\']*([^\s"\']{8,})', 'DB Password'),
                (r'[\s"\']*NODE_ENV[\s"\']*[:=][\s"\']*(production|development|staging)', 'NODE_ENV'),
                (r'[\s"\']*DEBUG[\s"\']*[:=][\s"\']*(True|true|1)', 'DEBUG Mode'),
            ],
            'secrets': [
                (r'[\s"\']*encryption[_-]?key[\s"\']*[:=][\s"\']*([a-zA-Z0-9/+=]{16,})', 'Encryption Key'),
                (r'[\s"\']*signing[_-]?key[\s"\']*[:=][\s"\']*([a-zA-Z0-9/+=]{16,})', 'Signing Key'),
                (r'[\s"\']*hmac[_-]?key[\s"\']*[:=][\s"\']*([a-zA-Z0-9/+=]{16,})', 'HMAC Key'),
                (r'-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----', 'Private Key Block'),
                (r'-----BEGIN CERTIFICATE-----', 'Certificate Block'),
                (r'[\s"\']*ssh[_-]?key[\s"\']*[:=][\s"\']*(ssh-[a-zA-Z0-9/+=]{100,})', 'SSH Key'),
            ],
        }
        for category, pattern_list in patterns.items():
            for pattern, label in pattern_list:
                for match in re.finditer(pattern, text, re.IGNORECASE):
                    val = match.group(1) if match.lastindex else match.group(0)
                    val = val.strip()[:200]
                    if len(val) > 5:
                        item = {'type': label, 'value': val, 'source': source[:100]}
                        if item not in self.results[category]:
                            self.results[category].append(item)
                            log(f"[{label}] {val[:60]}...", "FIND")

    def extract_endpoints_from_js(self, text, source):
        # API endpoints in JS
        patterns = [
            r'["\']([/][a-zA-Z0-9_\-/]{2,})["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.[a-z]+\(["\']([^"\']+)["\']',
            r'\.get\(["\']([^"\']+)["\']',
            r'\.post\(["\']([^"\']+)["\']',
            r'url:\s*["\']([^"\']+)["\']',
            r'endpoint:\s*["\']([^"\']+)["\']',
            r'baseURL:\s*["\']([^"\']+)["\']',
            r'[\s"\']*graphql[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-/]+)',
            r'[\s"\']*rest[\s"\']*[:=][\s"\']*([a-zA-Z0-9_\-/]+)',
            r'ws[s]?://[a-zA-Z0-9._-]+/[a-zA-Z0-9_\-/]*',
            r'/api/[a-zA-Z0-9_\-/]+',
            r'/v[0-9]+/[a-zA-Z0-9_\-/]+',
            r'/graphql/?',
            r'/subscriptions/?',
            r'/webhooks?/[a-zA-Z0-9_\-/]*',
            r'/callbacks?/[a-zA-Z0-9_\-/]*',
        ]
        for pattern in patterns:
            for match in re.finditer(pattern, text):
                ep = match.group(1) if match.lastindex else match.group(0)
                if ep.startswith('/'):
                    full = urljoin(self.base, ep)
                elif ep.startswith('http'):
                    full = ep
                else:
                    full = urljoin(self.base, '/' + ep)
                if self.domain in full and full not in [e['url'] for e in self.results['endpoints']]:
                    self.add_endpoint(full)

    def brute_dirs(self):
        log("Brute-force répertoires...", "INFO")
        urls = []
        for word in self.wordlist:
            for ext in self.extensions:
                urls.append(urljoin(self.base, f"/{word}{ext}"))
        def check(u):
            r = self.fetch(u, allow_redirects=False)
            if r and r.status_code in [200, 201, 204, 301, 302, 307, 401, 403, 405, 500]:
                return (u, r.status_code, len(r.content))
            return None
        with ThreadPoolExecutor(max_workers=self.threads) as ex:
            for fut in as_completed([ex.submit(check, u) for u in urls[:500]]):
                res = fut.result()
                if res:
                    u, status, size = res
                    self.add_endpoint(u, 'GET', status)
                    self.results['directories'].append({'url': u, 'status': status, 'size': size})
                    log(f"[{status}] {u} ({size}b)", "SUCCESS")

    def scan_js_files(self):
        log("Analyse fichiers JS...", "INFO")
        resp = self.fetch(self.base)
        if not resp:
            return
        soup = BeautifulSoup(resp.text, 'html.parser')
        js_urls = []
        for script in soup.find_all('script', src=True):
            src = script['src']
            if src.startswith('http'):
                js_urls.append(src)
            else:
                js_urls.append(urljoin(self.base, src))
        for js_url in js_urls[:30]:
            r = self.fetch(js_url)
            if r:
                self.results['js_files'].append(js_url)
                self.extract_secrets(r.text, js_url)
                self.extract_endpoints_from_js(r.text, js_url)

    def check_headers(self):
        log("Analyse headers HTTP...", "INFO")
        resp = self.fetch(self.base)
        if not resp:
            return
        self.results['headers'] = dict(resp.headers)
        for header, value in resp.headers.items():
            h = header.lower()
            if h == 'server':
                self.results['tech_stack'].append({'type': 'Server', 'value': value})
            elif h == 'x-powered-by':
                self.results['tech_stack'].append({'type': 'Framework', 'value': value})
            elif h == 'x-aspnet-version':
                self.results['tech_stack'].append({'type': 'ASP.NET', 'value': value})
            elif h == 'x-generator':
                self.results['tech_stack'].append({'type': 'CMS', 'value': value})
        self.results['cookies'] = [dict(name=c.name, value=c.value, domain=c.domain, secure=c.secure, httponly=c.has_nonstandard_attr('HttpOnly')) for c in resp.cookies]

    def check_cors(self):
        log("Test CORS...", "INFO")
        test_origins = [
            'https://evil.com',
            'null',
            f'https://{self.domain}.evil.com',
            'http://localhost',
            'file://',
        ]
        cors_results = []
        for origin in test_origins:
            r = self.fetch(self.base, headers={'Origin': origin})
            if r:
                acao = r.headers.get('Access-Control-Allow-Origin', '')
                acac = r.headers.get('Access-Control-Allow-Credentials', '')
                if acao == '*' or origin in acao:
                    cors_results.append({'origin': origin, 'acao': acao, 'credentials': acac})
                    log(f"CORS vulnérable: {origin} -> {acao}", "WARN")
        self.results['cors'] = cors_results

    def check_ssl(self):
        log("Analyse SSL/TLS...", "INFO")
        try:
            result = subprocess.run(
                ['openssl', 's_client', '-connect', f'{self.domain}:443', '-servername', self.domain],
                input='', capture_output=True, text=True, timeout=10
            )
            cert_info = result.stdout
            ssl_info = {
                'has_ssl': 'BEGIN CERTIFICATE' in cert_info,
                'protocol': None, 'cipher': None,
                'issuer': None, 'subject': None,
                'not_before': None, 'not_after': None, 'san': [],
            }
            for line in cert_info.splitlines():
                if 'Protocol' in line and ':' in line:
                    ssl_info['protocol'] = line.split(':', 1)[1].strip()
                elif 'Cipher' in line and ':' in line:
                    ssl_info['cipher'] = line.split(':', 1)[1].strip()
                elif line.startswith('issuer='):
                    ssl_info['issuer'] = line[7:].strip()
                elif line.startswith('subject='):
                    ssl_info['subject'] = line[8:].strip()
                elif line.startswith('notBefore='):
                    ssl_info['not_before'] = line[10:].strip()
                elif line.startswith('notAfter='):
                    ssl_info['not_after'] = line[9:].strip()
            self.results['ssl'] = ssl_info
        except Exception as e:
            self.results['ssl'] = {'has_ssl': False, 'error': str(e)}

    def dns_lookup(self):
        log("Recherche DNS...", "INFO")
        for rtype in ['A', 'AAAA', 'MX', 'NS', 'TXT', 'CNAME', 'SOA']:
            try:
                result = subprocess.run(['dig', '+short', rtype, self.domain], capture_output=True, text=True, timeout=5)
                if result.stdout.strip():
                    self.results['dns'][rtype] = result.stdout.strip().split('\n')
            except Exception:
                pass

    def find_subdomains(self):
        log("Recherche sous-domaines...", "INFO")
        subdomains = set()
        # From DNS
        if 'CNAME' in self.results['dns']:
            for cname in self.results['dns']['CNAME']:
                if cname.endswith(self.domain):
                    subdomains.add(cname.strip('.'))
        # Brute force
        common_subs = ['www', 'mail', 'ftp', 'admin', 'api', 'app', 'blog', 'shop', 'dev', 'test', 'staging', 'demo', 'portal', 'secure', 'vpn', 'remote', 'webmail', 'cpanel', 'webdisk', 'ns1', 'ns2', 'mx', 'smtp', 'pop', 'imap', 'cdn', 'static', 'assets', 'media', 'images', 'img', 'css', 'js', 'api-v1', 'api-v2', 'graphql', 'rest', 'ws', 'socket', 'chat', 'video', 'live', 'stream', 'download', 'upload', 'files', 'docs', 'wiki', 'support', 'help', 'forum', 'community', 'status', 'health', 'monitor', 'grafana', 'prometheus', 'kibana', 'jenkins', 'gitlab', 'github', 'bitbucket', 'docker', 'registry', 'npm', 'pypi', 'maven', 'nuget', 'apt', 'yum', 'snap', 'flatpak', 'brew', 'chocolatey', 'winget', 'scoop', 'vcpkg', 'conan', 'cargo', 'go', 'rubygems', 'pear', 'composer', 'packagist', 'drupal', 'wordpress', 'joomla', 'magento', 'prestashop', 'shopify', 'woocommerce', 'bigcommerce', 'squarespace', 'wix', 'weebly', 'godaddy', 'namecheap', 'cloudflare', 'aws', 'azure', 'gcp', 'digitalocean', 'linode', 'vultr', 'hetzner', 'ovh', 'scaleway', 'upcloud', 'packet', 'equinix', 'fastly', 'akamai', 'cloudfront', 's3', 'ec2', 'lambda', 'rds', 'dynamodb', 'elasticache', 'sqs', 'sns', 'ses', 'route53', 'cloudwatch', 'cloudformation', 'terraform', 'ansible', 'puppet', 'chef', 'salt', 'vagrant', 'packer', 'vault', 'consul', 'nomad', 'boundary', 'waypoint', 'serf', 'vault', 'consul-template', 'envoy', 'istio', 'linkerd', 'traefik', 'nginx', 'apache', 'caddy', 'haproxy', 'varnish', 'squid', 'trafficserver', 'ats', ' ATS']
        def check_sub(sub):
            sd = f"{sub}.{self.domain}"
            try:
                result = subprocess.run(['host', sd], capture_output=True, text=True, timeout=3)
                if 'has address' in result.stdout or 'has IPv6' in result.stdout:
                    return sd
            except Exception:
                pass
            return None
        with ThreadPoolExecutor(max_workers=30) as ex:
            for fut in as_completed([ex.submit(check_sub, s) for s in common_subs]):
                res = fut.result()
                if res:
                    subdomains.add(res)
                    log(f"Sous-domaine: {res}", "SUCCESS")
        self.results['subdomains'] = sorted(list(subdomains))

    def extract_emails_ips(self):
        log("Extraction emails et IPs...", "INFO")
        resp = self.fetch(self.base)
        if resp:
            emails = set(re.findall(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}', resp.text))
            ips = set(re.findall(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b', resp.text))
            self.results['emails'] = list(emails)[:50]
            self.results['ips'] = list(ips)[:50]

    def check_backup_files(self):
        log("Recherche fichiers backup...", "INFO")
        backups = [
            '/backup.zip', '/backup.tar.gz', '/backup.sql', '/dump.sql',
            '/db.sql', '/database.sql', '/site.zip', '/www.zip',
            '/.env', '/.env.local', '/.env.production', '/.env.dev',
            '/.git/config', '/.svn/entries', '/.htaccess',
            '/config.php', '/config.json', '/settings.json',
            '/phpinfo.php', '/info.php', '/_profiler/phpinfo',
            '/server-status', '/actuator/env', '/actuator/configprops',
            '/api-docs', '/swagger.json', '/openapi.json',
            '/.DS_Store', '/Thumbs.db', '/.idea/', '/.vscode/',
        ]
        for b in backups:
            url = urljoin(self.base, b)
            r = self.fetch(url, allow_redirects=False)
            if r and r.status_code == 200:
                self.results['backup_files'].append({'url': url, 'size': len(r.content)})
                log(f"Backup trouvé: {url}", "WARN")

    def scan_all(self):
        banner()
        log(f"Cible: {self.target}", "INFO")
        log("Démarrage scan complet...", "INFO")
        start = time.time()
        self.crawl_page(self.base)
        self.check_headers()
        self.check_cors()
        self.check_ssl()
        self.dns_lookup()
        self.find_subdomains()
        self.extract_emails_ips()
        self.check_backup_files()
        self.scan_js_files()
        self.brute_dirs()
        elapsed = time.time() - start
        log(f"Scan terminé en {elapsed:.1f}s", "SUCCESS")
        self.show_summary()
        self.save_report()

    def show_summary(self):
        print(f"\n{C.BOLD}{C.G}═══ RÉSULTATS DU SCAN ═══{C.RST}\n")
        cats = [
            ('Endpoints', 'endpoints'),
            ('API Keys', 'api_keys'),
            ('Tokens', 'tokens'),
            ('Variables d\'env', 'env_vars'),
            ('Firebase', 'firebase'),
            ('OAuth', 'oauth'),
            ('AWS Keys', 'aws_keys'),
            ('JWT', 'jwt'),
            ('Secrets', 'secrets'),
            ('Sous-domaines', 'subdomains'),
            ('Technologies', 'tech_stack'),
            ('Répertoires', 'directories'),
            ('Fichiers JS', 'js_files'),
            ('Formulaires', 'forms'),
            ('Cookies', 'cookies'),
            ('Emails', 'emails'),
            ('IPs', 'ips'),
            ('Backups', 'backup_files'),
            ('Commentaires', 'comments'),
        ]
        for label, key in cats:
            count = len(self.results[key])
            color = C.G if count > 0 else C.D
            print(f"  {color}{label:20} : {count}{C.RST}")
        print(f"\n{C.C}SSL: {self.results['ssl']}{C.RST}")
        print(f"{C.C}DNS: {list(self.results['dns'].keys())}{C.RST}")

    def save_report(self):
        filename = f"webrecon_{self.domain}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False, default=str)
        log(f"Rapport sauvegardé: {filename}", "SUCCESS")
        # Also save HTML report
        html_file = filename.replace('.json', '.html')
        self.generate_html_report(html_file)

    def generate_html_report(self, filename):
        html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>WebRecon Report - {self.domain}</title>
<style>
body{{font-family:monospace;background:#0a0a0a;color:#0f0;padding:20px}}
h1{{color:#0ff;border-bottom:2px solid #0ff}}
h2{{color:#ff0;margin-top:30px}}
table{{border-collapse:collapse;width:100%;margin:10px 0}}
th,td{{border:1px solid #0f0;padding:8px;text-align:left}}
th{{background:#003300;color:#0ff}}
tr:nth-child(even){{background:#001100}}
.critical{{color:#f00;font-weight:bold}}
.warning{{color:#ff0}}
.info{{color:#0ff}}
.success{{color:#0f0}}
</style></head><body>
<h1>WebRecon Scanner - {self.domain}</h1>
<p>Scan time: {self.results['scan_time']}</p>
"""
        for label, key in [
            ('Endpoints', 'endpoints'), ('API Keys', 'api_keys'), ('Tokens', 'tokens'),
            ('Firebase Config', 'firebase'), ('OAuth', 'oauth'), ('AWS Keys', 'aws_keys'),
            ('JWT Tokens', 'jwt'), ('Environment Variables', 'env_vars'), ('Secrets', 'secrets'),
            ('Subdomains', 'subdomains'), ('Technologies', 'tech_stack'), ('Directories', 'directories'),
            ('JavaScript Files', 'js_files'), ('Forms', 'forms'), ('Cookies', 'cookies'),
            ('Emails', 'emails'), ('IP Addresses', 'ips'), ('Backup Files', 'backup_files'),
        ]:
            items = self.results[key]
            html += f"<h2>{label} ({len(items)})</h2>"
            if items:
                html += "<table><tr>" + "".join(f"<th>{k}</th>" for k in items[0].keys()) + "</tr>"
                for item in items[:100]:
                    html += "<tr>" + "".join(f"<td>{str(v)[:100]}</td>" for v in item.values()) + "</tr>"
                html += "</table>"
            else:
                html += "<p>Aucun résultat</p>"
        html += "</body></html>"
        with open(filename, 'w', encoding='utf-8') as f:
            f.write(html)
        log(f"Rapport HTML: {filename}", "SUCCESS")

def interactive_menu():
    banner()
    target = input(f"{C.C}[?]{C.RST} URL cible (ex: https://example.com): ").strip()
    if not target:
        print(f"{C.R}[!] URL requise{C.RST}")
        return
    threads = input(f"{C.C}[?]{C.RST} Threads [20]: ").strip()
    threads = int(threads) if threads.isdigit() else 20
    scanner = WebRecon(target, threads)
    scanner.scan_all()

def main():
    parser = argparse.ArgumentParser(description='WebRecon Scanner - Reconnaissance Web')
    parser.add_argument('target', nargs='?', help='URL cible')
    parser.add_argument('-t', '--threads', type=int, default=20, help='Nombre de threads')
    parser.add_argument('-o', '--output', help='Fichier de sortie JSON')
    parser.add_argument('--menu', action='store_true', help='Mode interactif')
    args = parser.parse_args()
    if args.menu or not args.target:
        interactive_menu()
    else:
        scanner = WebRecon(args.target, args.threads)
        scanner.scan_all()
        if args.output:
            with open(args.output, 'w') as f:
                json.dump(scanner.results, f, indent=2, default=str)
            log(f"Résultats sauvegardés: {args.output}", "SUCCESS")

if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print(f"\n{C.Y}[!] Interrompu par l'utilisateur{C.RST}")
        sys.exit(0)
