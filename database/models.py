from database.db import getConnection

def createTables():
    conn = getConnection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS packets (
            filename TEXT,
            time FLOAT,
            info TEXT,
            json_content TEXT)               
    """)

    conn.commit()
    conn.close()

def insertPacket(filename, time, info, json_content):
    conn = getConnection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO packets (filename, time, info, json_content)
        VALUES (?, ?, ?, ?)
    """, (filename, time, info, json_content))

    conn.commit()
    conn.close()
