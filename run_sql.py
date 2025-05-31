#!/usr/bin/env python3
import sqlite3

def run_queries():
    conn = sqlite3.connect('traffic.db')
    cursor = conn.cursor()
    
    print("SQL Database Analysis Results")
    print("=" * 40)
    
    # Query 1: Hour with highest average response time
    cursor.execute("""
    SELECT 
        strftime('%H', timestamp) as hour,
        AVG(response_time_ms) as avg_time,
        COUNT(*) as count
    FROM request_logs
    GROUP BY strftime('%H', timestamp)
    ORDER BY avg_time DESC
    LIMIT 1
    """)
    result1 = cursor.fetchone()
    print(f"1. Hour with highest avg response time: {result1[0]}:00 ({result1[1]:.2f}ms, {result1[2]} requests)")
    
    # Query 2: IPs with >350 rate-limited requests
    cursor.execute("""
    SELECT ip_address, COUNT(*) as count
    FROM request_logs
    WHERE status_code = 429
    GROUP BY ip_address
    HAVING COUNT(*) > 350
    ORDER BY count DESC
    """)
    results2 = cursor.fetchall()
    print(f"2. IPs with >350 rate-limited requests: {len(results2)} found")
    for ip, count in results2:
        print(f"   {ip} - {count} requests")
    
    # Query 3: Total bytes for slow requests
    cursor.execute("""
    SELECT 
        COUNT(*) as count,
        SUM(bytes_sent) as total_bytes,
        AVG(response_time_ms) as avg_time
    FROM request_logs
    WHERE response_time_ms > 500
    """)
    result3 = cursor.fetchone()
    print(f"3. Slow requests (>500ms): {result3[0]} requests, {result3[1]:,} total bytes")
    
    conn.close()

if __name__ == "__main__":
    run_queries()
