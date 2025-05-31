#!/usr/bin/env python3
"""
SQL Query Execution Script for Task 4
Executes the SQL queries against traffic.db and saves results
"""

import sqlite3

def execute_sql_queries():
    """Execute SQL queries and display results"""
    print("SQL Database Analysis - Task 4")
    print("=" * 40)
    
    try:
        # Connect to database
        conn = sqlite3.connect('traffic.db')
        cursor = conn.cursor()
        
        print("Connected to traffic.db successfully")
        print()
        
        # Query 1: Hour with highest average response time
        print("1. HOUR WITH HIGHEST AVERAGE RESPONSE TIME:")
        print("-" * 45)
        query1 = """
        SELECT 
            strftime('%H', timestamp) as hour_of_day,
            AVG(response_time_ms) as avg_response_time,
            COUNT(*) as request_count
        FROM request_logs
        GROUP BY strftime('%H', timestamp)
        ORDER BY avg_response_time DESC
        LIMIT 1;
        """
        
        cursor.execute(query1)
        result1 = cursor.fetchone()
        if result1:
            hour, avg_time, count = result1
            print(f"Hour: {hour}:00")
            print(f"Average response time: {avg_time:.2f} ms")
            print(f"Number of requests: {count}")
        else:
            print("No data found")
        print()
        
        # Query 2: IPs with more than 350 rate-limited requests (429 status)
        print("2. IPs WITH >350 RATE-LIMITED REQUESTS (429 status):")
        print("-" * 50)
        query2 = """
        SELECT 
            ip_address,
            COUNT(*) as rate_limited_requests
        FROM request_logs
        WHERE status_code = 429
        GROUP BY ip_address
        HAVING COUNT(*) > 350
        ORDER BY rate_limited_requests DESC;
        """
        
        cursor.execute(query2)
        results2 = cursor.fetchall()
        if results2:
            for ip, count in results2:
                print(f"IP: {ip} - {count} rate-limited requests")
        else:
            print("No IPs found with >350 rate-limited requests")
        print()
        
        # Query 3: Total bytes for requests with response time > 500ms
        print("3. TOTAL BYTES FOR SLOW REQUESTS (>500ms):")
        print("-" * 42)
        query3 = """
        SELECT 
            COUNT(*) as slow_requests,
            SUM(bytes_sent) as total_bytes_sent,
            AVG(response_time_ms) as avg_response_time
        FROM request_logs
        WHERE response_time_ms > 500;
        """
        
        cursor.execute(query3)
        result3 = cursor.fetchone()
        if result3:
            count, total_bytes, avg_time = result3
            print(f"Number of slow requests: {count}")
            print(f"Total bytes sent: {total_bytes:,} bytes")
            print(f"Average response time: {avg_time:.2f} ms")
        else:
            print("No data found")
        print()
        
        # Additional analysis: Top IPs by request count
        print("4. ADDITIONAL ANALYSIS - TOP IPs BY REQUEST COUNT:")
        print("-" * 50)
        query4 = """
        SELECT 
            ip_address,
            COUNT(*) as total_requests,
            AVG(response_time_ms) as avg_response_time,
            SUM(CASE WHEN status_code >= 400 THEN 1 ELSE 0 END) as error_count
        FROM request_logs
        GROUP BY ip_address
        ORDER BY total_requests DESC
        LIMIT 10;
        """
        
        cursor.execute(query4)
        results4 = cursor.fetchall()
        if results4:
            for ip, total, avg_time, errors in results4:
                error_rate = (errors / total) * 100 if total > 0 else 0
                print(f"IP: {ip:<15} - {total:>4} requests, {avg_time:>7.1f}ms avg, {error_rate:>5.1f}% errors")
        
        conn.close()
        
        # Save results to file
        with open('task4_sql_results.txt', 'w') as f:
            f.write("SQL DATABASE ANALYSIS RESULTS\n")
            f.write("=" * 35 + "\n\n")
            
            f.write("1. HOUR WITH HIGHEST AVERAGE RESPONSE TIME:\n")
            if result1:
                hour, avg_time, count = result1
                f.write(f"Hour: {hour}:00, Avg Response Time: {avg_time:.2f}ms, Requests: {count}\n")
            else:
                f.write("No data found\n")
            f.write("\n")
            
            f.write("2. IPs WITH >350 RATE-LIMITED REQUESTS:\n")
            if results2:
                for ip, count in results2:
                    f.write(f"{ip} - {count} rate-limited requests\n")
            else:
                f.write("No IPs found with >350 rate-limited requests\n")
            f.write("\n")
            
            f.write("3. TOTAL BYTES FOR SLOW REQUESTS (>500ms):\n")
            if result3:
                count, total_bytes, avg_time = result3
                f.write(f"Slow requests: {count}, Total bytes: {total_bytes:,}, Avg time: {avg_time:.2f}ms\n")
            else:
                f.write("No data found\n")
        
        print("Results saved to 'task4_sql_results.txt'")
        
    except sqlite3.Error as e:
        print(f"Database error: {e}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    execute_sql_queries()
