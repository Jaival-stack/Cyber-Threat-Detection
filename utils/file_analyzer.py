# file analyzer - checks files for threats

import os
import hashlib
import re
from pathlib import Path

class FileAnalyzer:
    # analyzes files for bad stuff
    
    DANGEROUS_EXTENSIONS = {
        '.exe': 'CRITICAL',
        '.bat': 'CRITICAL',
        '.cmd': 'CRITICAL',
        '.scr': 'CRITICAL',
        '.vbs': 'CRITICAL',
        '.js': 'HIGH',
        '.jar': 'HIGH',
        '.zip': 'MEDIUM',
        '.ps1': 'CRITICAL',
        '.sh': 'HIGH',
        '.py': 'MEDIUM',
        '.pl': 'MEDIUM',
        '.docm': 'HIGH',
        '.xlsm': 'HIGH',
        '.pptm': 'HIGH',
        '.sys': 'CRITICAL',
        '.dll': 'HIGH',
        '.cab': 'MEDIUM'
    }
    
    SAFE_EXTENSIONS = ('.txt', '.pdf', '.jpg', '.jpeg', '.png', '.gif', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.csv', '.json', '.xml', '.html')
    
    MALWARE_HASHES = {
        'd41d8cd98f00b204e9800998ecf8427e': 'Empty file',
        'da39a3ee5e6b4b0d3255bfef95601890afd80709': 'Suspicious hash',
        '5d41402abc4b2a76b9719d911017c592': 'Known malware'
    }
    
    @staticmethod
    def calculate_file_hash(file_path, algorithm='md5'):
        # calculate file hash
        try:
            if algorithm == 'md5':
                hasher = hashlib.md5()
            elif algorithm == 'sha256':
                hasher = hashlib.sha256()
            elif algorithm == 'sha1':
                hasher = hashlib.sha1()
            else:
                return ""
            
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b''):
                    hasher.update(chunk)
            
            return hasher.hexdigest()
        except (FileNotFoundError, IOError) as e:
            return f"Error: {str(e)}"
    
    @staticmethod
    def get_file_extension(filename: str) -> str:
        """
        Extract file extension safely.
        
        Chapter 4: Immutable Data Structures (using pathlib)
        """
        return Path(filename).suffix.lower()
    
    @classmethod
    def analyze_file(cls, file_path):
        # analyze file for threats
        result = {
            'filename': os.path.basename(file_path),
            'file_size': 0,
            'file_extension': '',
            'file_hash': '',
            'threat_status': 'SAFE',
            'threat_level': 'LOW',
            'threat_type': 'None',
            'details': ''
        }
        
        try:
            # Check if file exists (Chapter 6: File operations)
            if not os.path.isfile(file_path):
                result['threat_status'] = 'ERROR'
                result['details'] = 'File not found'
                return result
            
            # Get file information
            file_size = os.path.getsize(file_path)
            result['file_size'] = file_size
            
            extension = cls.get_file_extension(file_path)
            result['file_extension'] = extension
            
            # Calculate file hash
            file_hash = cls.calculate_file_hash(file_path, 'md5')
            result['file_hash'] = file_hash
            
            # Threat 1: Check against known malware hashes
            if file_hash in cls.MALWARE_HASHES:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = 'CRITICAL'
                result['threat_type'] = 'Known Malware'
                result['details'] = f"File hash matches: {cls.MALWARE_HASHES[file_hash]}"
                return result
            
            # Threat 2: Check dangerous extensions
            if extension in cls.DANGEROUS_EXTENSIONS:
                result['threat_status'] = 'THREAT'
                result['threat_level'] = cls.DANGEROUS_EXTENSIONS[extension]
                result['threat_type'] = 'Dangerous Extension'
                result['details'] = f"Extension {extension} is flagged as {result['threat_level']}"
                return result
            
            # Threat 3: Check for double extensions (e.g., file.txt.exe)
            filename_without_ext = Path(file_path).stem
            if '.' in filename_without_ext:
                second_ext = '.' + filename_without_ext.split('.')[-1]
                if second_ext in cls.DANGEROUS_EXTENSIONS:
                    result['threat_status'] = 'THREAT'
                    result['threat_level'] = 'HIGH'
                    result['threat_type'] = 'Double Extension Spoofing'
                    result['details'] = f"File uses double extension masking: {second_ext}"
                    return result
            
            # Threat 4: Suspicious file size
            if file_size == 0:
                result['threat_status'] = 'SUSPICIOUS'
                result['threat_level'] = 'MEDIUM'
                result['threat_type'] = 'Empty File'
                result['details'] = "File is empty"
            elif file_size > 1000 * 1024 * 1024:  # > 1GB
                result['threat_status'] = 'SUSPICIOUS'
                result['threat_level'] = 'MEDIUM'
                result['threat_type'] = 'Unusually Large File'
                result['details'] = f"File size: {file_size / (1024*1024):.2f} MB"
            
            # Safe file
            if result['threat_status'] == 'SAFE':
                result['threat_level'] = 'LOW'
                result['details'] = 'File appears safe'
            
            return result
        
        except Exception as e:
            result['threat_status'] = 'ERROR'
            result['details'] = str(e)
            return result
    
    @staticmethod
    def validate_file_integrity(file_path: str, expected_hash: str) -> bool:
        """
        Verify file hasn't been modified by comparing hashes.
        
        Chapter 6: File validation
        """
        actual_hash = FileAnalyzer.calculate_file_hash(file_path, 'sha256')
        return actual_hash == expected_hash
    
    @classmethod
    def batch_analyze_files(cls, file_paths):
        # analyze multiple files
        results = []
        for file_path in file_paths:
            result = cls.analyze_file(file_path)
            results.append(result)
        return results
    
    @staticmethod
    def get_file_metadata(file_path):
        # get file info
        try:
            stat_info = os.stat(file_path)
            return {
                'size': stat_info.st_size,
                'modified_time': stat_info.st_mtime,
                'created_time': stat_info.st_ctime,
                'is_hidden': os.path.basename(file_path).startswith('.')
            }
        except Exception as e:
            return {'error': str(e)}


# Testing and demonstration
if __name__ == "__main__":
    print("File Analyzer Test:")
    print("-" * 50)
    
    # Example analysis
    test_file = "sample.txt"
    if os.path.exists(test_file):
        result = FileAnalyzer.analyze_file(test_file)
        print(f"File: {result['filename']}")
        print(f"Status: {result['threat_status']}")
        print(f"Level: {result['threat_level']}")
