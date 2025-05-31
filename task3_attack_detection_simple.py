#!/usr/bin/env python3
"""
Attack Pattern Detection Script
Task 3: Detect potential attack patterns in nginx logs
"""

import re
from collections import defaultdict, Counter

def parse_log_line(log_line):
    """Parse nginx log line to extract key fields"""
    # Extract IP
    ip_match = re.match(r'(\d+\.\d+\.\d+\.\d+)', log_line)
    if not ip_match:
        return None
    ip = ip_match.group(1)
    
    # Extract method and path from "METHOD PATH HTTP/VERSION"
    method_path_match = re.search(r'"([A-Z]+)\s+([^\s"]+)', log_line)
    method = method_path_match.group(1) if method_path_match else 'UNKNOWN'
    path = method_path_match.group(2) if method_path_match else 'UNKNOWN'
    
    # Extract status code 
    status_match = re.search(r'"[^"]*"\s+(\d{3})\s+\d+\s+\d+', log_line)
    status = int(status_match.group(1)) if status_match else 0
    
    return {
        'ip': ip,
        'method': method,
        'path': path,
        'status': status
    }

def analyze_attacks():
    """Analyze logs for attack patterns"""
    print("Attack Pattern Detection Analysis")
    print("=" * 50)
    
    ip_requests = Counter()
    ip_errors = defaultdict(int)
    ip_paths = defaultdict(set)
    ip_status_codes = defaultdict(list)
    
    total_lines = 0
    parsed_lines = 0
    
    # Parse log file
    with open('nginx_access.log', 'r', encoding='utf-8') as f:
        for line in f:
            total_lines += 1
            parsed = parse_log_line(line.strip())
            if parsed:
                parsed_lines += 1
                ip = parsed['ip']
                
                ip_requests[ip] += 1
                ip_paths[ip].add(parsed['path'])
                ip_status_codes[ip].append(parsed['status'])
                
                if parsed['status'] >= 400:
                    ip_errors[ip] += 1
    
    print(f"Processed {parsed_lines}/{total_lines} log lines")
    print()
    
    # Analysis 1: High volume IPs
    print("1. HIGH REQUEST VOLUME IPs:")
    print("-" * 30)
    top_ips = ip_requests.most_common(10)
    for ip, count in top_ips:
        if count > 300:  # Suspicious threshold
            error_rate = (ip_errors[ip] / count) * 100
            print(f"  {ip:<15} - {count:>4} requests ({error_rate:.1f}% errors)")
    print()
    
    # Analysis 2: High error rate IPs
    print("2. HIGH ERROR RATE IPs:")
    print("-" * 25)
    for ip in ip_requests:
        if ip_requests[ip] >= 50:  # Only consider IPs with significant activity
            error_rate = (ip_errors[ip] / ip_requests[ip]) * 100
            if error_rate > 70:  # High error rate threshold
                print(f"  {ip:<15} - {error_rate:.1f}% errors ({ip_errors[ip]}/{ip_requests[ip]})")
    print()
    
    # Analysis 3: Path scanning behavior
    print("3. PATH SCANNING BEHAVIOR:")
    print("-" * 27)
    for ip in ip_requests:
        unique_paths = len(ip_paths[ip])
        if unique_paths > 15:  # Many different paths could indicate scanning
            diversity = (unique_paths / ip_requests[ip]) * 100
            print(f"  {ip:<15} - {unique_paths:>3} unique paths ({diversity:.1f}% diversity)")
    print()
    
    # Analysis 4: Rate limiting violations (429 status)
    print("4. RATE LIMITING VIOLATIONS:")
    print("-" * 30)
    for ip in ip_requests:
        rate_limit_count = sum(1 for status in ip_status_codes[ip] if status == 429)
        if rate_limit_count > 100:
            percentage = (rate_limit_count / ip_requests[ip]) * 100
            print(f"  {ip:<15} - {rate_limit_count:>3} rate limits ({percentage:.1f}%)")
    print()
    
    # Summary - collect all flagged IPs
    flagged_ips = set()
    
    # Flag high volume IPs
    for ip, count in top_ips:
        if count > 300:
            flagged_ips.add(ip)
    
    # Flag high error rate IPs
    for ip in ip_requests:
        if ip_requests[ip] >= 50:
            error_rate = (ip_errors[ip] / ip_requests[ip]) * 100
            if error_rate > 70:
                flagged_ips.add(ip)
    
    # Flag scanning IPs
    for ip in ip_requests:
        if len(ip_paths[ip]) > 15:
            flagged_ips.add(ip)
    
    # Flag rate limited IPs
    for ip in ip_requests:
        rate_limit_count = sum(1 for status in ip_status_codes[ip] if status == 429)
        if rate_limit_count > 100:
            flagged_ips.add(ip)
    
    print("5. SUMMARY - FLAGGED IPs:")
    print("-" * 27)
    print(f"Total flagged IPs: {len(flagged_ips)}")
    
    if flagged_ips:
        print("\nTop flagged IPs by request volume:")
        flagged_with_counts = [(ip, ip_requests[ip]) for ip in flagged_ips]
        flagged_with_counts.sort(key=lambda x: x[1], reverse=True)
        
        for ip, count in flagged_with_counts:
            error_rate = (ip_errors[ip] / count) * 100
            print(f"  {ip:<15} - {count:>4} requests, {error_rate:.1f}% errors")
    
    return flagged_ips, ip_requests, ip_errors

if __name__ == "__main__":
    flagged_ips, ip_requests, ip_errors = analyze_attacks()
    
    # Save results to file
    with open('task3_attack_analysis.txt', 'w') as f:
        f.write("ATTACK PATTERN DETECTION RESULTS\n")
        f.write("=" * 40 + "\n\n")
        
        f.write("FLAGGED IPs FOR SUSPICIOUS BEHAVIOR:\n")
        f.write("-" * 40 + "\n")
        
        if flagged_ips:
            flagged_with_counts = [(ip, ip_requests[ip]) for ip in flagged_ips]
            flagged_with_counts.sort(key=lambda x: x[1], reverse=True)
            
            for ip, count in flagged_with_counts:
                error_rate = (ip_errors[ip] / count) * 100
                f.write(f"{ip} - {count} requests, {error_rate:.1f}% errors\n")
        else:
            f.write("No suspicious IPs detected\n")
        
        f.write(f"\nTotal flagged IPs: {len(flagged_ips)}\n")
    
    print(f"\nResults saved to 'task3_attack_analysis.txt'")
