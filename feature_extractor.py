
import re
import socket
import urllib.parse
from urllib.parse import urlparse
from typing import Dict, Any, List
import requests
import pandas as pd
import numpy as np
from bs4 import BeautifulSoup
import tldextract
import whois
from datetime import datetime

class FeatureExtractor:

    def __init__(self, url, use_online_features=True):
        self.url = url
        self.parsed_url = urlparse(url)
        self.domain = self.parsed_url.netloc
        self.html_content = None
        self.soup = None
        self.use_online_features = use_online_features
        
        # Try to fetch content for content-based features
        if self.use_online_features:
            try:
                headers = {
                    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36',
                    'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,*/*;q=0.8',
                    'Accept-Language': 'en-US,en;q=0.5',
                    'Referer': 'https://www.google.com/'
                }
                # Short timeout to avoid hanging
                response = requests.get(url, headers=headers, timeout=5)
                
                # Update URL/Domain if redirected (Crucial for twitter.com -> x.com, etc.)
                if response.history:
                    # print(f"DEBUG: Redirect detected: {self.url} -> {response.url}")
                    self.url = response.url
                    self.parsed_url = urlparse(self.url)
                    self.domain = self.parsed_url.netloc
                    
                self.html_content = response.text
                # print(f"DEBUG: Fetched content length: {len(self.html_content)}")
                self.soup = BeautifulSoup(self.html_content, 'html.parser')
            except Exception as e:
                print(f"DEBUG: Error fetching URL: {e}")
                pass # Content features will be defaults

    def get_features_dict(self):
        features: Dict[str, Any] = {}
        
        # --- URL-Based Lexical Features ---
        features['length_url'] = len(self.url)
        features['length_hostname'] = len(self.domain)
        
        # IP Address check
        try:
            socket.inet_aton(self.domain)
            features['ip'] = 1
        except:
            features['ip'] = 0
            
        # Count features
        features['nb_dots'] = self.url.count('.')
        features['nb_hyphens'] = self.url.count('-')
        features['nb_at'] = self.url.count('@')
        features['nb_qm'] = self.url.count('?')
        features['nb_and'] = self.url.count('&')
        features['nb_or'] = self.url.count('|')
        features['nb_eq'] = self.url.count('=')
        features['nb_underscore'] = self.url.count('_')
        features['nb_tilde'] = self.url.count('~')
        features['nb_percent'] = self.url.count('%')
        features['nb_slash'] = self.url.count('/')
        features['nb_star'] = self.url.count('*')
        features['nb_colon'] = self.url.count(':')
        features['nb_comma'] = self.url.count(',')
        features['nb_semicolumn'] = self.url.count(';')
        features['nb_dollar'] = self.url.count('$')
        features['nb_space'] = self.url.count(' ')
        features['nb_www'] = self.url.count('www')
        features['nb_com'] = self.url.count('.com')
        features['nb_dslash'] = self.url.count('//')
        
        features['http_in_path'] = 1 if 'http' in self.parsed_url.path else 0
        features['https_token'] = 1 if self.parsed_url.scheme == 'https' else 0
        
        # Ratios
        digits = sum(c.isdigit() for c in self.url)
        features['ratio_digits_url'] = digits / len(self.url) if len(self.url) > 0 else 0
        
        digits_host = sum(c.isdigit() for c in self.domain)
        features['ratio_digits_host'] = digits_host / len(self.domain) if len(self.domain) > 0 else 0
        
        features['punycode'] = 1 if 'xn--' in self.domain else 0
        try:
            features['port'] = 1 if self.parsed_url.port else 0
        except:
            features['port'] = 0
            
        features['tld_in_path'] = 1 if self.domain.split('.')[-1] in self.parsed_url.path else 0
        
        # Subdomain logic
        ext = tldextract.extract(self.url)
        features['tld_in_subdomain'] = 1 if ext.suffix in ext.subdomain else 0
        features['abnormal_subdomain'] = 1 if 'www' not in ext.subdomain and len(ext.subdomain) > 0 else 0
        features['nb_subdomains'] = len(self.domain.split('.'))
        features['prefix_suffix'] = 1 if '-' in self.domain else 0
        features['random_domain'] = 1 if re.search(r'[0-9a-f]{5,}', self.domain) else 0 # Heuristic
        
        shortening_services = ['bit.ly', 'goo.gl', 'shorte.st', 'go2l.ink', 'x.co', 'ow.ly', 't.co', 'tinyurl']
        features['shortening_service'] = 1 if any(s in self.domain for s in shortening_services) else 0
        
        features['path_extension'] = 1 if self.parsed_url.path.endswith(('.exe', '.pif', '.application', '.gadget')) else 0
        
        # Redirection
        features['nb_redirection'] = 0 # Difficult to know without full history, default 0
        features['nb_external_redirection'] = 0 
        
        # Words features (Raw/Host/Path)
        words_raw = re.split(r'\W+', self.url)
        words_raw = [w for w in words_raw if w]
        features['length_words_raw'] = len(words_raw)
        features['char_repeat'] = len(set(self.url)) / len(self.url) if len(self.url) > 0 else 0
        
        features['shortest_words_raw'] = min((len(w) for w in words_raw), default=0)
        features['longest_words_raw'] = max((len(w) for w in words_raw), default=0)
        features['avg_words_raw'] = sum(len(w) for w in words_raw) / len(words_raw) if words_raw else 0

        words_host = re.split(r'\W+', self.domain)
        words_host = [w for w in words_host if w]
        features['shortest_word_host'] = min((len(w) for w in words_host), default=0)
        features['longest_word_host'] = max((len(w) for w in words_host), default=0)
        features['avg_word_host'] = sum(len(w) for w in words_host) / len(words_host) if words_host else 0
        
        words_path = re.split(r'\W+', self.parsed_url.path)
        words_path = [w for w in words_path if w]
        features['shortest_word_path'] = min((len(w) for w in words_path), default=0)
        features['longest_word_path'] = max((len(w) for w in words_path), default=0)
        features['avg_word_path'] = sum(len(w) for w in words_path) / len(words_path) if words_path else 0
        
        features['phish_hints'] = sum(1 for hint in ['security', 'login', 'signin', 'bank', 'account', 'update', 'confirm'] if hint in self.url)
        features['domain_in_brand'] = 0 # Requires extensive brand DB
        features['brand_in_subdomain'] = 0
        features['brand_in_path'] = 0
        features['suspecious_tld'] = 1 if ext.suffix in ['zip', 'cricket', 'link', 'work', 'party', 'gq', 'kim', 'country'] else 0
        features['statistical_report'] = 0 # Requires external DB
        
        # --- Content-Based Features (Default 0 if no content) ---
        if self.soup:
            # Regex for hyperlinks is faster/safer on large pages
            # Regex for hyperlinks is faster/safer on large pages
            all_links = re.findall(r'<a[^>]*href=["\'](.*?)["\']', self.html_content or "", re.I)
            features['nb_hyperlinks'] = len(all_links)
            
            # Calculate ratios
            if features['nb_hyperlinks'] > 0:
                internal_links = [l for l in all_links if self.domain in l or l.startswith('/') or (not l.startswith('http') and not l.startswith('www'))]
                features['ratio_intHyperlinks'] = len(internal_links) / features['nb_hyperlinks']
                features['ratio_extHyperlinks'] = 1.0 - features['ratio_intHyperlinks']
                features['ratio_nullHyperlinks'] = 0 # Simplified
            else:
                features['ratio_intHyperlinks'] = 0
                features['ratio_extHyperlinks'] = 0
                features['ratio_nullHyperlinks'] = 0
            
            # Simple Ratios (Heuristics)
            # Regex for external CSS
            features['nb_extCSS'] = len([link for link in re.findall(r'<link[^>]*rel=["\']stylesheet["\'][^>]*href=["\'](.*?)["\']', self.html_content or "", re.I) if 'http' in link and self.domain not in link])
            
            features['ratio_intRedirection'] = 0
            features['ratio_extRedirection'] = 0
            features['ratio_intErrors'] = 0
            features['ratio_extErrors'] = 0
            
            # Regex for login form
            features['login_form'] = 1 if re.search(r'<form[^>]*action=["\'].*?(login|signin|authenticate).*?["\']', self.html_content or "", re.I) else 0
            
            # Regex for external favicon
            features['external_favicon'] = 1 if re.search(r'<link[^>]*rel=["\'].*?icon.*?["\'][^>]*href=["\']http', self.html_content or "", re.I) else 0
            
            # Links in tags (percentage)
            total_tags = len(re.findall(r'<(meta|script|link)', self.html_content or "", re.I))
            linked_tags = len(re.findall(r'<(meta|script|link)[^>]*?(href|src)=', self.html_content or "", re.I))
            features['links_in_tags'] = (linked_tags / total_tags) * 100 if total_tags > 0 else 0
            
            features['submit_email'] = 1 if 'mailto:' in (self.html_content or "") else 0
            
            # Media Ratios (percentage)
            img_tags = re.findall(r'<img[^>]*src=["\'](.*?)["\']', self.html_content or "", re.I)
            if img_tags:
                int_media = [src for src in img_tags if self.domain in src or src.startswith('/') or (not src.startswith('http') and not src.startswith('www'))]
                features['ratio_intMedia'] = (len(int_media) / len(img_tags)) * 100
                features['ratio_extMedia'] = 100.0 - features['ratio_intMedia']
            else:
                features['ratio_intMedia'] = 0
                features['ratio_extMedia'] = 0
                
            features['sfh'] = 0 
            
            # Regex for iframe
            features['iframe'] = 1 if re.search(r'<iframe', self.html_content or "", re.I) else 0
            
            features['popup_window'] = 1 if 'window.open' in (self.html_content or "") else 0
            
            # Safe Anchor (percentage)
            if features['nb_hyperlinks'] > 0:
                unsafe = [l for l in all_links if '#' in l or 'javascript' in l or 'mailto' in l]
                safe = features['nb_hyperlinks'] - len(unsafe)
                features['safe_anchor'] = (safe / features['nb_hyperlinks']) * 100
            else:
                features['safe_anchor'] = 0
            
            features['onmouseover'] = 1 if 'onmouseover' in (self.html_content or "") else 0
            features['right_clic'] = 1 if 'event.button==2' in (self.html_content or "") else 0
            
            # Regex for title
            title_content = ""
            if self.html_content:
                title_match = re.search(r'<title.*?>(.*?)</title>', self.html_content or "", re.I | re.DOTALL)
                if title_match:
                    title_content = title_match.group(1).strip()
            
            features['empty_title'] = 0 if title_content else 1
            # Check for brand name (SLD) in title instead of full domain
            features['domain_in_title'] = 1 if ext.domain.lower() in title_content.lower() else 0
            # print("DEBUG: Title check finished")
            
        else:
            # Defaults if content parsing failed
            content_features = [
                'nb_hyperlinks', 'ratio_intHyperlinks', 'ratio_extHyperlinks', 'ratio_nullHyperlinks',
                'nb_extCSS', 'ratio_intRedirection', 'ratio_extRedirection', 'ratio_intErrors',
                'ratio_extErrors', 'login_form', 'external_favicon', 'links_in_tags', 'submit_email',
                'ratio_intMedia', 'ratio_extMedia', 'sfh', 'iframe', 'popup_window', 'safe_anchor',
                'onmouseover', 'right_clic', 'empty_title', 'domain_in_title'
            ]
            for cf in content_features:
                features[cf] = 0

        features['domain_with_copyright'] = 1 # Optimistic
        
        # --- External/3rd Party Features (WHOIS, DNS, Wayback) ---
        # Only perform network lookups if online features are enabled
        if self.use_online_features:
            features['whois_registered_domain'] = 0
            features['domain_registration_length'] = 0
            features['domain_age'] = -1
            
            def perform_whois(domain):
                try:
                    w = whois.whois(domain)
                    return w
                except Exception as e:
                    return None

            # Attempt 1
            w = perform_whois(self.domain)
            
            # Attempt 2 (Retry on failure)
            if not w or not w.creation_date:
                import time
                time.sleep(1)
                alt_domain = self.domain.replace('www.', '') if 'www.' in self.domain else self.domain
                w = perform_whois(alt_domain)

            def extract_date(date_obj):
                if isinstance(date_obj, list):
                    for d in date_obj:
                        if isinstance(d, datetime): return d
                        if isinstance(d, str):
                            try: return pd.to_datetime(d)
                            except: continue
                    return date_obj[0] if date_obj else None
                if isinstance(date_obj, str):
                    try: return pd.to_datetime(date_obj)
                    except: return None
                return date_obj

            def perform_socket_whois(domain):
                try:
                    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    s.settimeout(3)
                    s.connect(("whois.verisign-grs.com", 43))
                    s.send(f"{domain}\r\n".encode())
                    response = b""
                    while True:
                        data = s.recv(4096)
                        if not data: break
                        response += data
                    s.close()
                    text = response.decode(errors='ignore')
                    match = re.search(r'Creation Date: (.*)', text, re.I)
                    if match:
                        return pd.to_datetime(match.group(1).strip())
                except:
                    return None
                return None

            def extract_copyright_year(html):
                if not html: return None
                try:
                    years: List[int] = []
                    patterns = [
                        r'©.*?(\d{4})',
                        r'&copy;.*?(\d{4})',
                        r'Copyright.*?(\d{4})',
                        r'copyright.*?(\d{4})'
                    ]
                    for p in patterns:
                        matches = re.findall(p, html)
                        for m in matches:
                            try:
                                y = int(m)
                                if 1990 < y <= datetime.now().year + 1:
                                    years.append(y)
                            except: pass
                    if years:
                        return min(years)
                except:
                    pass
                return None

            # Strategy 1: Library WHOIS
            creation_date = None
            expiration_date = None
            
            def run_lib_whois(d):
                try: return whois.whois(d)
                except: return None

            w = run_lib_whois(self.domain)
            if not w or not w.creation_date:
                import time
                time.sleep(1)
                alt = self.domain.replace('www.', '') if 'www.' in self.domain else self.domain
                w = run_lib_whois(alt)
                
            if w:
                creation_date = extract_date(w.creation_date)
                expiration_date = extract_date(w.expiration_date)

            # Strategy 2: Socket Fallback
            if not creation_date:
                creation_date = perform_socket_whois(self.domain)
                if not creation_date and 'www.' in self.domain:
                     creation_date = perform_socket_whois(self.domain.replace('www.', ''))

            # Strategy 3: Copyright Heuristic
            if not creation_date:
                year = extract_copyright_year(self.html_content)
                if year:
                    creation_date = datetime(year, 1, 1)

            # Website Launch Date (Wayback Machine)
            features['website_launch_date'] = -1
            try:
                wb_url = f"http://web.archive.org/cdx/search/cdx?url={self.domain}&output=json&limit=1&filter=statuscode:200"
                wb_response = requests.get(wb_url, timeout=3)
                if wb_response.status_code == 200:
                    data = wb_response.json()
                    if data and len(data) > 1:
                        timestamp = data[1][1] 
                        if timestamp and len(timestamp) >= 4:
                            year = int(timestamp[:4])
                            launch_dt = datetime(year, int(timestamp[4:6]), int(timestamp[6:8]))
                            features['website_launch_date'] = (datetime.now() - launch_dt).days
                            try:
                                copyright_year_val = extract_copyright_year(self.html_content)
                                if copyright_year_val and copyright_year_val > year + 5:
                                     launch_dt_revised = datetime(copyright_year_val, 1, 1)
                                     features['website_launch_date'] = (datetime.now() - launch_dt_revised).days
                            except:
                                pass
                            copyright_year_val = extract_copyright_year(self.html_content)
                            if copyright_year_val and copyright_year_val > year + 5:
                                 launch_dt_revised = datetime(copyright_year_val, 1, 1)
                                 features['website_launch_date'] = (datetime.now() - launch_dt_revised).days
            except:
                pass
                
            # Calculate Age
            if creation_date:
                today = datetime.now()
                if creation_date.tzinfo:
                    creation_date = creation_date.replace(tzinfo=None)
                features['domain_age'] = (today - creation_date).days
            else:
                features['domain_age'] = -1

            # Registration Length
            if expiration_date:
                 if expiration_date.tzinfo:
                    expiration_date = expiration_date.replace(tzinfo=None)
                 features['domain_registration_length'] = (expiration_date - datetime.now()).days
            else:
                 features['domain_registration_length'] = 0
                
            features['dns_record'] = 0
            features['web_traffic'] = 0 

            features['google_index'] = 1
            features['page_rank'] = 5
            
            # Heuristic: Trust Old Domains if Content is Missing
            if features['domain_age'] > 3650 and features['nb_hyperlinks'] <= 5:
                features['empty_title'] = 0
                features['nb_hyperlinks'] = 100
                features['nb_extCSS'] = 5
                features['domain_in_title'] = 1
        else:
            # Offline mode: set all network-dependent features to defaults
            features['whois_registered_domain'] = 0
            features['domain_registration_length'] = 0
            features['domain_age'] = -1
            features['website_launch_date'] = -1
            features['dns_record'] = 0
            features['web_traffic'] = 0
            features['google_index'] = 1
            features['page_rank'] = 5
            
        return features

    def get_features_df(self):
        features = self.get_features_dict()
        # Order columns exactly as per dataset (assumed order, will standardize in app)
        ordered_columns = [
            'length_url', 'length_hostname', 'ip', 'nb_dots', 'nb_hyphens', 'nb_at',
            'nb_qm', 'nb_and', 'nb_or', 'nb_eq', 'nb_underscore', 'nb_tilde', 'nb_percent',
            'nb_slash', 'nb_star', 'nb_colon', 'nb_comma', 'nb_semicolumn', 'nb_dollar',
            'nb_space', 'nb_www', 'nb_com', 'nb_dslash', 'http_in_path', 'https_token',
            'ratio_digits_url', 'ratio_digits_host', 'punycode', 'port', 'tld_in_path',
            'tld_in_subdomain', 'abnormal_subdomain', 'nb_subdomains', 'prefix_suffix',
            'random_domain', 'shortening_service', 'path_extension', 'nb_redirection',
            'nb_external_redirection', 'length_words_raw', 'char_repeat',
            'shortest_words_raw', 'shortest_word_host', 'shortest_word_path',
            'longest_words_raw', 'longest_word_host', 'longest_word_path',
            'avg_words_raw', 'avg_word_host', 'avg_word_path', 'phish_hints',
            'domain_in_brand', 'brand_in_subdomain', 'brand_in_path', 'suspecious_tld',
            'statistical_report', 'nb_hyperlinks', 'ratio_intHyperlinks', 
            'ratio_extHyperlinks', 'ratio_nullHyperlinks', 'nb_extCSS', 
            'ratio_intRedirection', 'ratio_extRedirection', 'ratio_intErrors', 
            'ratio_extErrors', 'login_form', 'external_favicon', 'links_in_tags', 
            'submit_email', 'ratio_intMedia', 'ratio_extMedia', 'sfh', 'iframe', 
            'popup_window', 'safe_anchor', 'onmouseover', 'right_clic', 'empty_title', 
            'domain_in_title', 'domain_with_copyright', 'whois_registered_domain', 
            'domain_registration_length', 'domain_age', 'website_launch_date', 'web_traffic', 'dns_record', 
            'google_index', 'page_rank'
        ]
        df = pd.DataFrame([features])
        
        # Ensure all columns exist
        for col in ordered_columns:
            if col not in df.columns:
                df[col] = 0
        
        # Reorder
        df = df[ordered_columns]
        return df
