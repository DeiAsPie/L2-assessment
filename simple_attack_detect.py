#!/usr/bin/env python3
"""Simple attack detection that works"""
import re
from collections import Counter

def analyze():
    ip_counts = Counter()
    ip_errors = Counter()
    
    with open('nginx_access.log', 'r') as f:
        for line in f:
            ip_match = re.match(r'(\d+\.\d+\.\d+\.\d+)', line)
            if ip_match:
                ip = ip_match.group(1)
                ip_counts[ip] += 1
                
                # Check for error status codes
                if ' 4' in line[-100:] or ' 5' in line[-100:]:
                    ip_errors[ip] += 1
    
    print("Top IPs by request count:")
    for ip, count in ip_counts.most_common(10):
        error_rate = (ip_errors[ip] / count) * 100
        print(f"{ip}: {count} requests, {error_rate:.1f}% errors")

if __name__ == "__main__":
    analyze()
