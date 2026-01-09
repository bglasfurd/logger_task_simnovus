from fastapi import FastAPI, UploadFile, File
import shutil
import os
import uuid

from cleaningpacket import process_pcap

app = FastAPI()

UPLOAD_DIR = "/tmp/pcaps"
os.makedirs(UPLOAD_DIR, exist_ok=True)

@app.post("/upload")
async def upload_file(file: UploadFile = File(...)):
    unique_filename = f"{uuid.uuid4()}_{file.filename}"
    path = os.path.join(UPLOAD_DIR, unique_filename)

    with open(path, "wb") as f:
        shutil.copyfileobj(file.file, f)

    result = process_pcap(path)
    return {
        "uploaded_file": file.filename,
        "result": result
    }
