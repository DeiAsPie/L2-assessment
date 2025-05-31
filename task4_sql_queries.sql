-- SQL Queries for Task 4: Database Analysis
-- Using the traffic.db SQLite database

-- Query 1: Find the hour of the day with the highest average response time
SELECT 
    strftime('%H', timestamp) as hour_of_day,
    AVG(response_time_ms) as avg_response_time,
    COUNT(*) as request_count
FROM request_logs
GROUP BY strftime('%H', timestamp)
ORDER BY avg_response_time DESC
LIMIT 1;

-- Query 2: Identify IPs that sent more than 350 requests with a 429 status code (rate-limited)
SELECT 
    ip_address,
    COUNT(*) as rate_limited_requests
FROM request_logs
WHERE status_code = 429
GROUP BY ip_address
HAVING COUNT(*) > 350
ORDER BY rate_limited_requests DESC;

-- Query 3: Calculate total bytes sent for requests where response time > 500ms
SELECT 
    COUNT(*) as slow_requests,
    SUM(bytes_sent) as total_bytes_sent,
    AVG(response_time_ms) as avg_response_time
FROM request_logs
WHERE response_time_ms > 500;
