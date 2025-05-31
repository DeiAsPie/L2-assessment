#!/usr/bin/env python3
print("Starting attack detection...")

import re
from collections import defaultdict, Counter

print("Imports successful")

def parse_log_line(log_line):
    """Parse nginx log line to extract key fields"""
    # Extract IP
    ip_match = re.match(r'(\d+\.\d+\.\d+\.\d+)', log_line)
    if not ip_match:
        return None
    return ip_match.group(1)

# Quick test
print("Testing log parsing...")
try:
    with open('nginx_access.log', 'r', encoding='utf-8') as f:
        for i, line in enumerate(f):
            if i >= 3:
                break
            ip = parse_log_line(line.strip())
            print(f"  Line {i+1}: {ip}")
    print("Log parsing test successful")
except Exception as e:
    print(f"Error during test: {e}")

print("Script completed successfully")
