import sqlite3

# Connect to database
conn = sqlite3.connect('traffic.db')
cursor = conn.cursor()

print("Task 4: SQL Database Analysis Results")
print("=" * 45)

# Query 1
print("\n1. Hour with highest average response time:")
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
result = cursor.fetchone()
print(f"Hour: {result[0]}:00, Avg Response Time: {result[1]:.2f}ms, Requests: {result[2]}")

# Query 2
print("\n2. IPs with >350 rate-limited requests (429 status):")
cursor.execute("""
SELECT ip_address, COUNT(*) as count
FROM request_logs
WHERE status_code = 429
GROUP BY ip_address
HAVING COUNT(*) > 350
ORDER BY count DESC
""")
results = cursor.fetchall()
if results:
    for ip, count in results:
        print(f"  {ip} - {count} requests")
else:
    print("  No IPs found with >350 rate-limited requests")

# Query 3
print("\n3. Total bytes for requests >500ms response time:")
cursor.execute("""
SELECT 
    COUNT(*) as count,
    SUM(bytes_sent) as total_bytes,
    AVG(response_time_ms) as avg_time
FROM request_logs
WHERE response_time_ms > 500
""")
result = cursor.fetchone()
print(f"  Slow requests: {result[0]}, Total bytes: {result[1]:,}, Avg time: {result[2]:.2f}ms")

conn.close()
print("\nSQL analysis completed!")
