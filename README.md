A Python-based multi-vector Cyber Threat Detection System 
designed to simulate real-world SOC analyst workflows by 
identifying and classifying threats across four attack surfaces.

# What it does:
- URL Analysis — Detects phishing attempts using homograph 
  attack identification and blacklist matching
- File Analysis — Flags dangerous file extensions (.exe, etc.) 
  and classifies risk using CVSS scoring
- Email Analysis — Identifies suspicious/temporary domains 
  and validates email formats
- Phone Analysis — Validates numbers against known threat 
  patterns and blacklists

# Tech Stack:
Python | Streamlit | SQLite | Modular MVC Architecture

# Key Features:
- Batch analysis to scan multiple URLs and emails 
  simultaneously
- SQLite-backed threat logging with statistics across FILE, 
  URL, EMAIL, and PHONE threat types
- Severity classification (CRITICAL / HIGH / MEDIUM / SAFE)
- Dedicated test suite (test_project.py) to verify all 
  analyzer modules independently
- Clean web UI built with Streamlit for non-technical users

# SOC Relevance:
Mirrors core L1 SOC analyst tasks including alert triaging, 
threat classification, incident logging, and phishing detection 
— built to deepen hands-on understanding of security 
operations workflows.
