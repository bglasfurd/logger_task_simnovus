FROM python:3.9-slim

# Install TShark (System Dependency)
RUN apt-get update && \
    DEBIAN_FRONTEND=noninteractive apt-get install -y tshark && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY . .

# Run the script
CMD ["python", "cleaningpacket.py"]