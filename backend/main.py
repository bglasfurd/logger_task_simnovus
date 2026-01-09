from fastapi import FastAPI, UploadFile, File
import shutil
from cleaningpacket import process_pcap
from database.models import createTables
import os

app = FastAPI()

createTables()

from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # or ["http://localhost:3000"]
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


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