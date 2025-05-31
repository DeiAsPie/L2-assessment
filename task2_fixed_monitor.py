#!/usr/bin/env python3
"""
Fixed Python Monitor Script
Task 2: Monitor log file and alert if error rates exceed 10% in a 5-minute window.

BUGS IDENTIFIED AND FIXED:
1. Regex pattern didn't match the actual log format
2. Status code was treated as string instead of integer in comparison
3. Error rate calculation was wrong (missing * 100 for percentage)
4. Time zone parsing issue - timestamp parsing needed adjustment
5. Final window check was missing proper condition check

"""

import re
from datetime import datetime

def parse_log_line(log_line):
    """Parse nginx log line - fixed regex pattern to match actual format"""
    # The log format appears to be complex, let's extract the basic needed info
    # Pattern: IP - ACTION [TIMESTAMP] "DOMAIN" "METHOD PATH HTTP/VERSION" STATUS BYTES1 BYTES2 ...
    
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
    
    # Extract status code - look for the pattern after the quoted strings
    # Usually appears as: "..." "..." STATUS BYTES BYTES
    status_match = re.search(r'"[^"]*"\s+(\d{3})\s+\d+\s+\d+', log_line)
    if not status_match:
        return None
    status = int(status_match.group(1))
    
    # Parse timestamp correctly
    try:
        # Try with timezone first
        timestamp = datetime.strptime(timestamp_str, '%d/%b/%Y:%H:%M:%S %z')
    except ValueError:
        try:
            # Fallback without timezone
            timestamp_no_tz = timestamp_str.split(' ')[0]
            timestamp = datetime.strptime(timestamp_no_tz, '%d/%b/%Y:%H:%M:%S')
        except ValueError:
            return None
    
    return {
        'timestamp': timestamp,
        'status': status,
        'ip': ip
    }

def is_error_status(status):
    """Check if status code is an error (400-599)"""
    return 400 <= status <= 599  # Fixed: status is now int, not string

def monitor_logs(log_file):
    """Monitor logs for error rate spikes"""
    try:
        with open(log_file, 'r', encoding='utf-8') as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: Log file '{log_file}' not found!")
        return
    except Exception as e:
        print(f"Error reading log file: {e}")
        return
    
    window_size = 5  # 5 minutes
    error_threshold = 0.10  # 10%
    current_window_start = None
    window_requests = 0
    window_errors = 0
    total_requests = 0
    total_errors = 0
    alerts_generated = 0

    print(f"Monitoring log file: {log_file}")
    print(f"Window size: {window_size} minutes")
    print(f"Error threshold: {error_threshold * 100}%")
    print("-" * 50)

    for line_num, line in enumerate(lines, 1):
        log_data = parse_log_line(line.strip())
        if log_data is None:
            continue
        
        timestamp = log_data['timestamp']
        status = log_data['status']
        total_requests += 1

        # Initialize first window
        if current_window_start is None:
            current_window_start = timestamp
        
        # Check if we need to move to next window
        time_diff = (timestamp - current_window_start).total_seconds() / 60
        if time_diff > window_size:
            # Check current window before moving to next
            if window_requests > 0:
                error_rate = window_errors / window_requests  # Fixed: removed * 100 here since we compare to 0.10
                if error_rate > error_threshold:
                    print(f"ALERT! Error rate {error_rate * 100:.2f}% exceeds threshold at {current_window_start}")
                    alerts_generated += 1
            
            # Start new window
            current_window_start = timestamp
            window_requests = 0
            window_errors = 0

        # Add request to current window
        window_requests += 1
        if is_error_status(status):
            window_errors += 1
            total_errors += 1

    # Check final window (this was missing in original code)
    if window_requests > 0:
        error_rate = window_errors / window_requests
        if error_rate > error_threshold:
            print(f"ALERT! Error rate {error_rate * 100:.2f}% exceeds threshold at {current_window_start}")
            alerts_generated += 1
    
    # Summary
    print("-" * 50)
    print(f"Monitoring complete:")
    print(f"Total requests processed: {total_requests}")
    print(f"Total errors: {total_errors}")
    print(f"Overall error rate: {(total_errors/total_requests)*100:.2f}%" if total_requests > 0 else "0%")
    print(f"Alerts generated: {alerts_generated}")

if __name__ == "__main__":
    monitor_logs('nginx_access.log')
