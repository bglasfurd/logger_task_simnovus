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

