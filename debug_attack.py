#!/usr/bin/env python3
import re

def parse_log_line(log_line):
    """Parse nginx log line to extract key fields"""
    # Extract IP
    ip_match = re.match(r'(\d+\.\d+\.\d+\.\d+)', log_line)
    if not ip_match:
        return None
    return ip_match.group(1)

# Test with first few lines
try:
    with open('nginx_access.log', 'r', encoding='utf-8') as f:
        for i, line in enumerate(f):
            if i >= 5:
                break
            ip = parse_log_line(line.strip())
            print(f"Line {i+1}: IP = {ip}")
            print(f"Raw line: {line.strip()[:100]}...")
            print()
except Exception as e:
    print(f"Error: {e}")
