import sqlite3

# Connect to the database
conn = sqlite3.connect('traffic.db')
cursor = conn.cursor()

# Get table schema
cursor.execute("SELECT sql FROM sqlite_master WHERE type='table'")
schemas = cursor.fetchall()
print("Table schemas:")
for schema in schemas:
    print(schema[0])

# Get sample data
cursor.execute("SELECT * FROM request_logs LIMIT 5")
rows = cursor.fetchall()
print("\nSample data:")
for row in rows:
    print(row)

# Get column info
cursor.execute("PRAGMA table_info(request_logs)")
columns = cursor.fetchall()
print("\nColumn info:")
for col in columns:
    print(col)

conn.close()
