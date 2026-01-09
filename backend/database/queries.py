from database.db import getConnection


def filter(keys):
    def recursiveKeySearch(data, target_keys):
        results = {}
        if isinstance(data, dict):
            for k, v in data.items():
                if k in target_keys:
                    results[k] = v  
 
                nested = recursiveKeySearch(v, target_keys)
                if nested:
                    results.update(nested)
        elif isinstance(data, list):
            for item in data:
                nested = recursiveKeySearch(item, target_keys)
                if nested:
                    results.update(nested)
        return results
    
    conn = getConnection()
    cursor = conn.cursor()
    cursor.execute("SELECT json_content FROM packets")
    rows = cursor.fetchall()
    conn.close()
 
    results = []
    for (json_str,) in rows:
        data = json.loads(json_str)
        matches = recursiveKeySearch(data, keys)
        if matches:
            results.append(matches)
    
    return results


def insertPacket(filename, time, info, json_content):
    conn = getConnection()
    cursor = conn.cursor()

    cursor.execute("""
        INSERT INTO packets (filename, time, info, json_content)
        VALUES (?, ?, ?, ?)
    """, (filename, time, info, json_content))

    conn.commit()
    conn.close()
