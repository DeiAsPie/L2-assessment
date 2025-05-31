#!/usr/bin/env python3
"""
Nginx Log Analysis Script
Task 1: Analyze nginx_access.log file to:
- Identify top 5 IP addresses by request count
- Calculate percentage of requests with status codes 400-599
- Find average response size for GET requests
"""

import re
from collections import Counter

def parse_nginx_log_line(line):
    """Parse a single nginx log line and extract relevant information"""
    # Pattern for nginx log format:
    # IP - ACTION [TIMESTAMP] "DOMAIN" "METHOD PATH HTTP/VERSION" STATUS BYTES_1 BYTES_2 ...
    pattern = r'(\d+\.\d+\.\d+\.\d+) - (\w+) \[([^\]]+)\] "([^"]+)" "(\w+) ([^"]+)" (\d+) (\d+) (\d+)'
    
    match = re.match(pattern, line.strip())
    if match:
        ip = match.group(1)
        action = match.group(2)
        timestamp = match.group(3)
        domain = match.group(4)
        method = match.group(5)
        path = match.group(6)
        status_code = int(match.group(7))
        bytes_1 = int(match.group(8))
        bytes_2 = int(match.group(9))
        
        return {
            'ip': ip,
            'action': action,
            'timestamp': timestamp,
            'domain': domain,
            'method': method,
            'path': path,
            'status_code': status_code,
            'bytes_1': bytes_1,
            'bytes_2': bytes_2,
            'response_size': bytes_2  # Using bytes_2 as response size
        }
    return None

def analyze_nginx_logs(log_file):
    """Analyze nginx logs and generate report"""
    ip_counter = Counter()
    total_requests = 0
    error_requests = 0
    get_requests = []
    
    print(f"Analyzing log file: {log_file}")
    print("=" * 50)
    
    try:
        with open(log_file, 'r', encoding='utf-8') as f:
            for line_num, line in enumerate(f, 1):
                if line.strip():  # Skip empty lines
                    parsed = parse_nginx_log_line(line)
                    if parsed:
                        total_requests += 1
                        ip_counter[parsed['ip']] += 1
                        
                        # Check for error status codes (400-599)
                        if 400 <= parsed['status_code'] <= 599:
                            error_requests += 1
                        
                        # Collect GET requests for response size analysis
                        if parsed['method'] == 'GET':
                            get_requests.append(parsed['response_size'])
                    else:
                        print(f"Warning: Could not parse line {line_num}: {line.strip()[:100]}...")
    
    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' not found!")
        return
    except Exception as e:
        print(f"Error reading log file: {e}")
        return
    
    # Generate report
    print(f"Total requests processed: {total_requests}")
    print()
    
    # Task 1.1: Top 5 IP addresses by request count
    print("1. TOP 5 IP ADDRESSES BY REQUEST COUNT:")
    print("-" * 40)
    top_ips = ip_counter.most_common(5)
    for i, (ip, count) in enumerate(top_ips, 1):
        percentage = (count / total_requests) * 100
        print(f"{i}. {ip:<15} - {count:>4} requests ({percentage:.2f}%)")
    print()
    
    # Task 1.2: Percentage of error requests (400-599 status codes)
    error_percentage = (error_requests / total_requests) * 100 if total_requests > 0 else 0
    print("2. ERROR RATE ANALYSIS:")
    print("-" * 25)
    print(f"Total requests: {total_requests}")
    print(f"Error requests (4xx-5xx): {error_requests}")
    print(f"Error percentage: {error_percentage:.2f}%")
    print()
    
    # Task 1.3: Average response size for GET requests
    if get_requests:
        avg_response_size = sum(get_requests) / len(get_requests)
        print("3. GET REQUESTS RESPONSE SIZE ANALYSIS:")
        print("-" * 38)
        print(f"Total GET requests: {len(get_requests)}")
        print(f"Average response size: {avg_response_size:.2f} bytes")
        print(f"Min response size: {min(get_requests)} bytes")
        print(f"Max response size: {max(get_requests)} bytes")
    else:
        print("3. No GET requests found in the log file")
    
    # Write results to file
    with open('task1_results.txt', 'w') as f:
        f.write("NGINX LOG ANALYSIS RESULTS\n")
        f.write("=" * 30 + "\n\n")
        
        f.write("TOP 5 IP ADDRESSES BY REQUEST COUNT:\n")
        for i, (ip, count) in enumerate(top_ips, 1):
            percentage = (count / total_requests) * 100
            f.write(f"{i}. {ip} - {count} requests ({percentage:.2f}%)\n")
        f.write("\n")
        
        f.write(f"ERROR RATE: {error_percentage:.2f}% ({error_requests}/{total_requests})\n\n")
        
        if get_requests:
            f.write(f"AVERAGE GET REQUEST RESPONSE SIZE: {avg_response_size:.2f} bytes\n")
        else:
            f.write("AVERAGE GET REQUEST RESPONSE SIZE: No GET requests found\n")
    
    print("\nResults also saved to 'task1_results.txt'")

if __name__ == "__main__":
    analyze_nginx_logs('nginx_access.log')
