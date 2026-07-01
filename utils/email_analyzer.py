# email analyzer - checks email threats

import re

class EmailAnalyzer:
    # analyzes emails
    
    LEGITIMATE_PROVIDERS = ('gmail.com', 'yahoo.com', 'outlook.com', 'hotmail.com', 'protonmail.com', 'tutanota.com', 'icloud.com', 'aol.com', 'mail.com', 'yandex.com', 'qq.com', 'zoho.com')
    
    SUSPICIOUS_DOMAINS = {
        'tempmail.com': 'Temporary',
        'guerrillamail.com': 'Anonymous',
        'mailinator.com': 'Disposable',
        'trashmail.com': 'Temporary'
    }
    
    PHISHING_EMAIL_PATTERNS = {
        r'nore?ply@': 'No-reply',
        r'no-reply': 'No-reply',
        r'postmaster@': 'Postmaster',
        r'admin@': 'Admin',
        r'support.*fake.*': 'Fake support'
    }
    
    @staticmethod
    def is_valid_email_format(email):
        # check if email format is ok
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        
        if not email:
            return False, "Email is empty"
        
        if len(email) > 254:
            return False, "Email too long"
        
        if '@' not in email:
            return False, "Missing @"
        
        parts = email.split('@')
        if len(parts) != 2:
            return False, "Multiple @ symbols"
        
        local_part, domain = parts
        
        if not local_part or len(local_part) > 64:
            return False, "Local part bad"
        
        if not re.match(email_pattern, email):
            return False, "Bad format"
        
        return True, "OK"
    
    @staticmethod
    def extract_domain(email):
        # get domain from email
        try:
            return email.split('@')[1].lower() if '@' in email else ""
        except:
            return ""
    
    @staticmethod
    def extract_username(email):
        # get username
        try:
            return email.split('@')[0].lower() if '@' in email else ""
        except:
            return ""
    
    @classmethod
    def check_domain_reputation(cls, email):
        # check if domain is safe
        domain = cls.extract_domain(email)
        result = {
            'domain': domain,
            'is_suspicious': False,
            'is_temporary': False,
            'threat_level': 'LOW',
            'details': ''
        }
        
        if not domain:
            return result
        
        if domain in cls.SUSPICIOUS_DOMAINS:
            result['is_suspicious'] = True
            result['is_temporary'] = True
            result['threat_level'] = 'MEDIUM'
            result['details'] = f"Suspicious domain: {cls.SUSPICIOUS_DOMAINS[domain]}"
            return result
        
        if domain not in cls.LEGITIMATE_PROVIDERS:
            if not any(pattern in domain for pattern in ['company', 'corp', 'org', 'gov', 'edu']):
                if domain.count('.') < 2:
                    result['is_suspicious'] = True
                    result['threat_level'] = 'MEDIUM'
                    result['details'] = f"Unknown domain: {domain}"
        
        return result
    
    @classmethod
    def detect_email_spoofing(cls, email):
        # detect spoofing tricks
        result = {
            'is_spoofed': False,
            'spoofing_type': '',
            'details': ''
        }
        
        username = cls.extract_username(email)
        domain = cls.extract_domain(email)
        
        common_providers = ['gmail', 'yahoo', 'outlook', 'google', 'facebook', 'amazon']
        
        for provider in common_providers:
            if provider[:-1] in username and provider not in username:
                result['is_spoofed'] = True
                result['spoofing_type'] = 'Typosquatting'
                result['details'] = f"Username copying {provider}"
                return result
            
            suspicious_username = username.replace('0', 'o').replace('1', 'l').replace('3', 'e')
            if provider in suspicious_username:
                result['is_spoofed'] = True
                result['spoofing_type'] = 'Character Substitution'
                result['details'] = f"Username trying to impersonate {provider}"
                return result
        
        brands = ['google', 'facebook', 'apple', 'microsoft', 'amazon']
        for brand in brands:
            if brand in domain and domain != f'{brand}.com':
                result['is_spoofed'] = True
                result['spoofing_type'] = 'Domain Spoofing'
                result['details'] = f"Domain spoofing {brand}"
                return result
        
        return result
    
    @classmethod
    def detect_phishing_patterns(cls, email):
        # check phishing patterns
        result = {
            'is_phishing': False,
            'patterns_found': [],
            'threat_level': 'LOW',
            'details': ''
        }
        
        email_lower = email.lower()
        
        for pattern, description in cls.PHISHING_EMAIL_PATTERNS.items():
            if re.search(pattern, email_lower):
                result['patterns_found'].append(description)
                result['is_phishing'] = True
        
        if result['is_phishing']:
            result['threat_level'] = 'HIGH'
            result['details'] = f"Phishing patterns: {'; '.join(result['patterns_found'])}"
        
        username = cls.extract_username(email)
        
        if re.search(r'\d{3,}$', username):
            result['details'] += " | Bad numbers in username"
            result['threat_level'] = 'MEDIUM'
        
        if re.search(r'(.)\1{4,}', username):
            result['details'] += " | Weird repeated chars"
            result['threat_level'] = 'MEDIUM'
        
        return result
    
    @classmethod
    def analyze_email(cls, email):
        # analyze email for threats
        result = {
            'email': email,
            'is_valid': False,
            'threat_status': 'SAFE',
            'threat_level': 'LOW',
            'threat_type': 'None',
            'domain': '',
            'details': []
        }
        
        try:
            is_valid, reason = cls.is_valid_email_format(email)
            if not is_valid:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'HIGH'
                result['threat_type'] = 'Invalid Format'
                result['details'].append(f"Invalid email format: {reason}")
                return result
            
            result['is_valid'] = True
            result['domain'] = cls.extract_domain(email)
            
            # Threat 2: Check domain reputation
            domain_check = cls.check_domain_reputation(email)
            if domain_check['is_suspicious']:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = domain_check['threat_level']
                result['threat_type'] = 'Suspicious Domain'
                result['details'].append(domain_check['details'])
            
            # Threat 3: Detect email spoofing
            spoofing_check = cls.detect_email_spoofing(email)
            if spoofing_check['is_spoofed']:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'CRITICAL'
                result['threat_type'] = 'Email Spoofing'
                result['details'].append(f"{spoofing_check['spoofing_type']}: {spoofing_check['details']}")
            
            # Threat 4: Detect phishing patterns
            phishing_check = cls.detect_phishing_patterns(email)
            if phishing_check['is_phishing']:
                if result['threat_status'] == 'SAFE':
                    result['threat_status'] = 'SUSPICIOUS'
                result['threat_level'] = phishing_check['threat_level']
                result['threat_type'] = 'Phishing Pattern'
                result['details'].append(phishing_check['details'])
            
            # Finalize result
            if result['threat_status'] == 'SAFE':
                result['threat_level'] = 'LOW'
                result['details'].append('Email appears safe')
            
            result['details'] = ' | '.join(result['details'])
            
            return result
        
        except Exception as e:
            result['threat_status'] = 'ERROR'
            result['details'] = str(e)
            return result
    
    @classmethod
    def batch_analyze_emails(cls, emails):
        # analyze multiple emails
        results = []
        for email in emails:
            result = cls.analyze_email(email)
            results.append(result)
        return results


# Testing
if __name__ == "__main__":
    print("Email Analyzer Test:")
    print("-" * 50)
    
    test_emails = [
        "user@gmail.com",
        "noreply@malicious.com",
        "admin@tempmail.com"
    ]
    
    for test_email in test_emails:
        result = EmailAnalyzer.analyze_email(test_email)
        print(f"\nEmail: {result['email']}")
        print(f"Status: {result['threat_status']}")
        print(f"Type: {result['threat_type']}")
