# url analyzer - checks bad urls

import re
from urllib.parse import urlparse, unquote

class URLAnalyzer:
    # analyzes urls for threats
    
    PHISHING_KEYWORDS = ('verify', 'confirm', 'update', 'login', 'signin', 'validate', 'authenticate', 'secure', 'urgent', 'action', 'click', 'alert', 'warning', 'confirm', 'payment', 'account', 'suspended')
    
    PHISHING_DOMAINS = {
        'paypa1.com': 'PayPal copy',
        'amaz0n.com': 'Amazon copy',
        'go0gle.com': 'Google copy',
        'facebook-security.com': 'Facebook copy',
        'steam-trade.net': 'Steam copy'
    }
    
    MALICIOUS_DOMAINS = {
        'malware-site.com': 'Malware',
        'botnet-c2.ru': 'Botnet',
        'ransomware-pay.net': 'Ransomware',
        'spyware-download.com': 'Spyware'
    }
    
    @staticmethod
    def is_valid_url(url):
        # check if url looks ok
        url_pattern = r'^https?://[^\s/$.?#].[^\s]*$'
        return bool(re.match(url_pattern, url, re.IGNORECASE))
    
    @staticmethod
    def parse_url(url):
        # get url parts
        try:
            parsed = urlparse(url)
            return {
                'scheme': parsed.scheme,
                'domain': parsed.netloc,
                'path': parsed.path,
                'params': parsed.params,
                'query': parsed.query,
                'fragment': parsed.fragment
            }
        except:
            return {}
    
    @classmethod
    @classmethod
    def detect_homograph_attack(cls, url):
        # detect homograph attacks (fake domains using similar characters)
        result = {
            'is_homograph': False,
            'suspicious_chars': [],
            'details': ''
        }
        
        suspicious_patterns = {
            'i': ['1', 'l'],
            'o': ['0'],
            's': ['5', '$'],
            'z': ['2']
        }
        
        domain = cls.parse_url(url).get('domain', '').lower()
        
        # Check for number-letter substitutions
        for char, replacements in suspicious_patterns.items():
            for replacement in replacements:
                if replacement in domain and char not in domain:
                    result['suspicious_chars'].append((replacement, char))
                    result['is_homograph'] = True
        
        if result['is_homograph']:
            result['details'] = f"Possible homograph attack: {', '.join([f'{r}->{c}' for r, c in result['suspicious_chars']])}"
        
        return result
    
    @classmethod
    def check_phishing_patterns(cls, url):
        # check phishing patterns in url
        result = {
            'has_phishing_keywords': False,
            'keywords_found': [],
            'threat_level': 'LOW',
            'details': ''
        }
        
        url_lower = url.lower()
        
        for keyword in cls.PHISHING_KEYWORDS:
            if keyword in url_lower:
                result['keywords_found'].append(keyword)
                result['has_phishing_keywords'] = True
        
        if result['keywords_found']:
            result['threat_level'] = 'HIGH'
            result['details'] = f"Phishing keywords: {', '.join(result['keywords_found'])}"
        
        if re.search(r'[?&].*pass|[?&].*pwd|[?&].*token', url_lower):
            result['threat_level'] = 'CRITICAL'
            result['details'] += " | Suspicious parameters"
        
        return result
    
    @classmethod
    def analyze_url(cls, url):
        # analyze url for threats
        result = {
            'url': url,
            'is_valid': False,
            'threat_status': 'SAFE',
            'threat_level': 'LOW',
            'threat_type': 'None',
            'details': [],
            'components': {}
        }
        
        try:
            # Threat 1: Check URL validity
            if not cls.is_valid_url(url):
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'HIGH'
                result['threat_type'] = 'Invalid URL Format'
                result['details'].append("URL format is invalid or malformed")
                return result
            
            result['is_valid'] = True
            components = cls.parse_url(url)
            result['components'] = components
            domain = components.get('domain', '').lower()
            
            # Threat 2: Check against known malicious domains
            if domain in cls.MALICIOUS_DOMAINS:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'CRITICAL'
                result['threat_type'] = 'Known Malicious Domain'
                result['details'].append(f"Domain blacklisted: {cls.MALICIOUS_DOMAINS[domain]}")
                return result
            
            # Threat 3: Check against phishing domains
            if domain in cls.PHISHING_DOMAINS:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'CRITICAL'
                result['threat_type'] = 'Phishing Domain'
                result['details'].append(f"Phishing domain detected: {cls.PHISHING_DOMAINS[domain]}")
                return result
            
            # Threat 4: Detect homograph attacks
            homograph_check = cls.detect_homograph_attack(url)
            if homograph_check['is_homograph']:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'HIGH'
                result['threat_type'] = 'Homograph Attack'
                result['details'].append(homograph_check['details'])
            
            # Threat 5: Check phishing patterns
            phishing_check = cls.check_phishing_patterns(url)
            if phishing_check['has_phishing_keywords']:
                if result['threat_status'] == 'SAFE':
                    result['threat_status'] = 'SUSPICIOUS'
                result['threat_level'] = phishing_check['threat_level']
                result['threat_type'] = 'Phishing Pattern'
                result['details'].append(phishing_check['details'])
            
            # Threat 6: Check for suspicious protocols
            scheme = components.get('scheme', '').lower()
            if scheme not in ['http', 'https']:
                result['threat_status'] = 'SUSPICIOUS'
                result['threat_level'] = 'MEDIUM'
                result['details'].append(f"Non-standard protocol: {scheme}")
            
            # Threat 7: Check for IP address instead of domain
            if re.match(r'^(\d{1,3}\.){3}\d{1,3}', domain):
                result['threat_status'] = 'SUSPICIOUS'
                result['threat_level'] = 'MEDIUM'
                result['threat_type'] = 'IP Address URL'
                result['details'].append("URL uses IP address instead of domain")
            
            # Check for URL encoding attack (suspicious encoded characters)
            if '%' in url and re.search(r'%[0-9a-f]{2}', url, re.IGNORECASE):
                result['details'].append("URL contains encoded characters (possible attack)")
            
            # Finalize details string
            result['details'] = ' | '.join(result['details']) if result['details'] else 'URL appears safe'
            
            if result['threat_status'] == 'SAFE':
                result['threat_level'] = 'LOW'
                result['details'] = 'URL appears safe'
            
            return result
        
        except Exception as e:
            result['threat_status'] = 'ERROR'
            result['details'] = str(e)
            return result
    
    @staticmethod
    def extract_domain(url):
        # get domain from url
        try:
            parsed = urlparse(url)
            return parsed.netloc.lower()
        except:
            return ""
    
    @classmethod
    def batch_analyze_urls(cls, urls):
        # analyze multiple urls
        results = []
        for url in urls:
            result = cls.analyze_url(url)
            results.append(result)
        return results


# Testing
if __name__ == "__main__":
    print("URL Analyzer Test:")
    print("-" * 50)
    
    test_urls = [
        "https://www.google.com",
        "https://paypa1.com/login",
        "https://malware-site.com/download"
    ]
    
    for test_url in test_urls:
        result = URLAnalyzer.analyze_url(test_url)
        print(f"\nURL: {result['url']}")
        print(f"Status: {result['threat_status']}")
        print(f"Type: {result['threat_type']}")
