#!/usr/bin/env python3
"""
Attack Pattern Detection Script
Task 3: Detect potential attack patterns in nginx logs

This script analyzes logs to identify:
1. IPs with excessive request rates
2. IPs with high error rates
3. IPs attempting multiple different paths (scanning)
4. IPs with unusual user agent patterns
5. IPs hitting specific vulnerable endpoints
"""

import re
from collections import defaultdict, Counter
from datetime import datetime, timedelta

def parse_log_line(log_line):
    """Parse nginx log line to extract key fields"""
    # Extract IP
    ip_match = re.match(r'(\d+\.\d+\.\d+\.\d+)', log_line)
    if not ip_match:
        return None
    ip = ip_match.group(1)
    
    # Extract timestamp
    timestamp_match = re.search(r'\[([^\]]+)\]', log_line)
    if not timestamp_match:
        return None
    timestamp_str = timestamp_match.group(1)
    
    # Extract method and path
    method_path_match = re.search(r'"([A-Z]+)\s+([^\s]+)\s+HTTP', log_line)
    method = method_path_match.group(1) if method_path_match else 'UNKNOWN'
    path = method_path_match.group(2) if method_path_match else 'UNKNOWN'
    
    # Extract status code
    status_match = re.search(r'"[^"]*"\s+(\d{3})\s+\d+\s+\d+', log_line)
    status = int(status_match.group(1)) if status_match else 0
    
    # Extract user agent
    user_agent_match = re.search(r'"Mozilla[^"]*"', log_line)
    user_agent = user_agent_match.group(0) if user_agent_match else ''
    
    # Parse timestamp
    try:
        timestamp = datetime.strptime(timestamp_str.split(' ')[0], '%d/%b/%Y:%H:%M:%S')
    except ValueError:
        return None
    
    return {
        'ip': ip,
        'timestamp': timestamp,
        'method': method,
        'path': path,
        'status': status,
        'user_agent': user_agent,
        'raw_line': log_line
    }

def detect_attack_patterns(log_file):
    """Analyze logs for attack patterns"""
    print(f"Analyzing attack patterns in: {log_file}")
    print("=" * 60)
    
    # Data structures for analysis
    ip_stats = defaultdict(lambda: {
        'requests': 0,
        'errors': 0,
        'paths': set(),
        'user_agents': set(),
        'timestamps': [],
        'status_codes': []
    })
    
    suspicious_paths = [
        '/admin', '/wp-admin', '/phpmyadmin', '/login', '/.env', 
        '/config', '/backup', '/wp-config.php', '/xmlrpc.php',
        '/.git', '/api', '/upload', '/shell', '/cmd'
    ]
      try:
        with open(log_file, 'r', encoding='utf-8') as f:
            total_lines = 0
            parsed_lines = 0
            
            for line in f:
                total_lines += 1
                parsed = parse_log_line(line.strip())
                if parsed:
                    parsed_lines += 1
                    ip = parsed['ip']
                    
                    # Collect stats for this IP
                    ip_stats[ip]['requests'] += 1
                    ip_stats[ip]['paths'].add(parsed['path'])
                    ip_stats[ip]['user_agents'].add(parsed['user_agent'])
                    ip_stats[ip]['timestamps'].append(parsed['timestamp'])
                    ip_stats[ip]['status_codes'].append(parsed['status'])
                    
                    if parsed['status'] >= 400:
                        ip_stats[ip]['errors'] += 1
            
        print(f"Processed {parsed_lines}/{total_lines} log lines")
        print()
    
    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' not found!")
        return
    except Exception as e:
        print(f"Error reading log file: {e}")
        return
    
    print(f"Processed {parsed_lines}/{total_lines} log lines")
    print()
    
    # Analysis 1: High request rate IPs
    print("1. HIGH REQUEST RATE ANALYSIS:")
    print("-" * 35)
    request_threshold = 300  # More than 300 requests could be suspicious
    high_volume_ips = []
    
    for ip, stats in ip_stats.items():
        if stats['requests'] > request_threshold:
            high_volume_ips.append((ip, stats['requests']))
    
    high_volume_ips.sort(key=lambda x: x[1], reverse=True)
    
    if high_volume_ips:
        for ip, count in high_volume_ips[:10]:
            error_rate = (ip_stats[ip]['errors'] / count) * 100
            print(f"  {ip:<15} - {count:>4} requests (Error rate: {error_rate:.1f}%)")
    else:
        print("  No IPs with unusually high request rates detected")
    print()
    
    # Analysis 2: High error rate IPs
    print("2. HIGH ERROR RATE ANALYSIS:")
    print("-" * 30)
    error_rate_threshold = 80  # More than 80% error rate
    high_error_ips = []
    
    for ip, stats in ip_stats.items():
        if stats['requests'] >= 10:  # Only consider IPs with at least 10 requests
            error_rate = (stats['errors'] / stats['requests']) * 100
            if error_rate >= error_rate_threshold:
                high_error_ips.append((ip, error_rate, stats['requests']))
    
    high_error_ips.sort(key=lambda x: x[1], reverse=True)
    
    if high_error_ips:
        for ip, error_rate, total_requests in high_error_ips[:10]:
            print(f"  {ip:<15} - {error_rate:.1f}% errors ({ip_stats[ip]['errors']}/{total_requests})")
    else:
        print("  No IPs with unusually high error rates detected")
    print()
    
    # Analysis 3: Path scanning behavior
    print("3. PATH SCANNING ANALYSIS:")
    print("-" * 27)
    path_threshold = 20  # More than 20 different paths could indicate scanning
    scanning_ips = []
    
    for ip, stats in ip_stats.items():
        unique_paths = len(stats['paths'])
        if unique_paths > path_threshold:
            scanning_ips.append((ip, unique_paths, stats['requests']))
    
    scanning_ips.sort(key=lambda x: x[1], reverse=True)
    
    if scanning_ips:
        for ip, path_count, total_requests in scanning_ips[:10]:
            diversity = (path_count / total_requests) * 100
            print(f"  {ip:<15} - {path_count:>3} unique paths ({diversity:.1f}% diversity)")
    else:
        print("  No IPs showing path scanning behavior detected")
    print()
    
    # Analysis 4: Suspicious path access
    print("4. SUSPICIOUS PATH ACCESS:")
    print("-" * 28)
    suspicious_access = defaultdict(list)
    
    for ip, stats in ip_stats.items():
        for path in stats['paths']:
            for sus_path in suspicious_paths:
                if sus_path in path:
                    suspicious_access[ip].append(path)
    
    if suspicious_access:
        for ip, paths in list(suspicious_access.items())[:10]:
            unique_sus_paths = list(set(paths))
            print(f"  {ip:<15} - Accessed: {', '.join(unique_sus_paths[:3])}")
            if len(unique_sus_paths) > 3:
                print(f"  {'':<15}   ... and {len(unique_sus_paths)-3} more")
    else:
        print("  No access to suspicious paths detected")
    print()
    
    # Analysis 5: Rate limiting violations (429 status codes)
    print("5. RATE LIMITING VIOLATIONS:")
    print("-" * 30)
    rate_limited_ips = []
    
    for ip, stats in ip_stats.items():
        rate_limit_count = sum(1 for status in stats['status_codes'] if status == 429)
        if rate_limit_count > 50:  # More than 50 rate limit violations
            rate_limited_ips.append((ip, rate_limit_count, stats['requests']))
    
    rate_limited_ips.sort(key=lambda x: x[1], reverse=True)
    
    if rate_limited_ips:
        for ip, rate_limit_count, total_requests in rate_limited_ips[:10]:
            percentage = (rate_limit_count / total_requests) * 100
            print(f"  {ip:<15} - {rate_limit_count:>3} rate limits ({percentage:.1f}% of requests)")
    else:
        print("  No significant rate limiting violations detected")
    print()
    
    # Summary of flagged IPs
    flagged_ips = set()
    for ip, _ in high_volume_ips:
        flagged_ips.add(ip)
    for ip, _, _ in high_error_ips:
        flagged_ips.add(ip)
    for ip, _, _ in scanning_ips:
        flagged_ips.add(ip)
    for ip in suspicious_access:
        flagged_ips.add(ip)
    for ip, _, _ in rate_limited_ips:
        flagged_ips.add(ip)
    
    print("6. SUMMARY OF FLAGGED IPs:")
    print("-" * 27)
    if flagged_ips:
        print(f"Total unique IPs flagged for suspicious behavior: {len(flagged_ips)}")
        print("\nTop flagged IPs by request volume:")
        flagged_with_counts = [(ip, ip_stats[ip]['requests']) for ip in flagged_ips]
        flagged_with_counts.sort(key=lambda x: x[1], reverse=True)
        
        for ip, count in flagged_with_counts[:15]:
            error_rate = (ip_stats[ip]['errors'] / count) * 100
            print(f"  {ip:<15} - {count:>4} requests, {error_rate:.1f}% errors")
    else:
        print("No IPs flagged for suspicious behavior")
    
    return flagged_ips, ip_stats

def save_results(flagged_ips, ip_stats, output_file='task3_attack_analysis.txt'):
    """Save attack analysis results to file"""
    with open(output_file, 'w') as f:
        f.write("ATTACK PATTERN DETECTION RESULTS\n")
        f.write("=" * 40 + "\n\n")
        
        f.write("FLAGGED IPs FOR SUSPICIOUS BEHAVIOR:\n")
        f.write("-" * 40 + "\n")
        
        if flagged_ips:
            flagged_with_counts = [(ip, ip_stats[ip]['requests']) for ip in flagged_ips]
            flagged_with_counts.sort(key=lambda x: x[1], reverse=True)
            
            for ip, count in flagged_with_counts:
                error_rate = (ip_stats[ip]['errors'] / count) * 100
                unique_paths = len(ip_stats[ip]['paths'])
                f.write(f"{ip} - {count} requests, {error_rate:.1f}% errors, {unique_paths} unique paths\n")
        else:
            f.write("No suspicious IPs detected\n")
        
        f.write(f"\nTotal flagged IPs: {len(flagged_ips)}\n")
    
    print(f"\nResults saved to '{output_file}'")

if __name__ == "__main__":
    flagged_ips, ip_stats = detect_attack_patterns('nginx_access.log')
    save_results(flagged_ips, ip_stats)
