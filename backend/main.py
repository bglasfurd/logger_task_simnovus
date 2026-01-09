from fastapi import FastAPI, UploadFile, File
import shutil
from backend.cleaningpacket import process_pcap
from database.models import createTables
import os

app = FastAPI()

createTables()

@app.post("/upload")
async def upload_pcap(file: UploadFile = File(...)):
    # ✅ Ensure uploads directory exists
    os.makedirs("uploads", exist_ok=True)

    file_path = f"uploads/{file.filename}"

    with open(file_path, "wb") as buffer:
        shutil.copyfileobj(file.file, buffer)

    result = process_pcap(file_path)

    return {
        "summary": result
    }