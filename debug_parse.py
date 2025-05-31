#!/usr/bin/env python3
import re
from datetime import datetime

# Test the log parsing with actual log lines
test_lines = [
    '49.217.128.165 - HIT [17/May/2025:00:41:58 +0800] "api.customer.com" "GET /login HTTP/1.1" 503 2603 652 "-" "Mozilla/5.0 (Windows NT 6.1; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/40.0.2214.115 Safari/537.36" "-" "192.168.10.10:80" cc="DE" rt=0.929 uct="0.087" uht="0.147" urt="0.073" ucs="503"',
    '124.217.216.236 - HIT [17/May/2025:03:18:38 +0800] "api.customer.com" "GET /static/style.css HTTP/1.1" 200 442 702 "-" "Mozilla/5.0 (compatible; MSIE 5.0; Windows NT 5.01; Trident/3.1)" "-" "192.168.10.10:80" cc="CN" rt=0.466 uct="0.049" uht="0.073" urt="0.133" ucs="200"'
]

def parse_log_line(log_line):
    # Try different patterns
    pattern1 = r'(\d+\.\d+\.\d+\.\d+) - (\w+) \[([^\]]+)\] "([^"]+)" "([^"]+)" (\d+) (\d+) (\d+)'
    pattern2 = r'(\d+\.\d+\.\d+\.\d+) - (\w+) \[([^\]]+)\] "([^"]*)" "([^"]*)" (\d+) (\d+) (\d+)'
    
    for pattern in [pattern1, pattern2]:
        match = re.match(pattern, log_line)
        if match:
            print(f"Matched with pattern: {pattern}")
            print(f"Groups: {match.groups()}")
            return True
    return False

for line in test_lines:
    print(f"Testing line: {line[:100]}...")
    result = parse_log_line(line)
    print(f"Result: {result}")
    print("-" * 50)
