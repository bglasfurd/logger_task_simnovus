import json
import os
import subprocess
import shutil
from database import models
# ================= TSHARK DETECTION =================

possible_paths = [
    "/Applications/Wireshark.app/Contents/MacOS/tshark",  # macOS
    r"C:\Program Files\Wireshark\tshark.exe",             # Windows
    "/usr/bin/tshark",                                    # Linux
    "tshark"                                              # PATH
]

tshark_path = None
for path in possible_paths:
    if os.path.exists(path) or shutil.which(path):
        tshark_path = path if os.path.exists(path) else shutil.which(path)
        break

if not tshark_path:
    raise RuntimeError("Could not find TShark")

print(f"Using TShark at: {tshark_path}")

# ================= CONFIG =================

PREFIX_TO_REMOVE = "lte-rrc."

# ================= HELPERS =================

def clean_keys(data):
    """Remove lte-rrc. prefix recursively"""
    if isinstance(data, dict):
        return {
            key.replace(PREFIX_TO_REMOVE, ""): clean_keys(value)
            for key, value in data.items()
        }
    elif isinstance(data, list):
        return [clean_keys(item) for item in data]
    return data


def get_packet_name(data):
    """
    Decide filename EXACTLY like Wireshark Info column
    """

    # ---------- 1. BCCH (SIBs) ----------
    try:
        bcch = data.get("BCCH_DL_SCH_Message_element", {}) \
                   .get("bCCH_DL_SCH_Message.message_tree", {}) \
                   .get("c1_tree", {})

        # SIB1
        if "systemInformationBlockType1_element" in bcch:
            sib1 = bcch["systemInformationBlockType1_element"]
            cell_id = sib1.get("cellAccessRelatedInfo_element", {}) \
                          .get("cellIdentity", "unknown") \
                          .replace(":", "")
            return f"SIB1_Cell_{cell_id}"

        # SIB2 / SIB3 / SIB4 / SIB5
        if "systemInformation_element" in bcch:
            sibs = bcch["systemInformation_element"] \
                .get("criticalExtensions_tree", {}) \
                .get("systemInformation_r8_element", {}) \
                .get("sib_TypeAndInfo_tree", {})

            found = []
            for item in sibs.values():
                sib_item = item.get("sib_TypeAndInfo_item_tree", {})
                if "sib2_element" in sib_item:
                    found.append("SIB2")
                if "sib3_element" in sib_item:
                    found.append("SIB3")
                if "sib4_element" in sib_item:
                    found.append("SIB4")
                if "sib5_element" in sib_item:
                    found.append("SIB5")

            if found:
                return "_".join(found)
    except Exception:
        pass

    # ---------- 2. UL CCCH ----------
    try:
        ul_ccch = data.get("UL_CCCH_Message_element", {}) \
                      .get("uL_CCCH_Message.message_tree", {}) \
                      .get("c1_tree", {})
        if "rrcConnectionRequest_element" in ul_ccch:
            return "RRC_Connection_Request"
    except Exception:
        pass

    # ---------- 3. DL CCCH ----------
    try:
        dl_ccch = data.get("DL_CCCH_Message_element", {}) \
                      .get("dL_CCCH_Message.message_tree", {}) \
                      .get("c1_tree", {})
        if "rrcConnectionSetup_element" in dl_ccch:
            return "RRC_Connection_Setup"
    except Exception:
        pass

    # ---------- 4. UL DCCH ----------
    try:
        ul_dcch = data.get("UL_DCCH_Message_element", {}) \
                      .get("uL_DCCH_Message.message_tree", {}) \
                      .get("c1_tree", {})
        if "rrcConnectionSetupComplete_element" in ul_dcch:
            return "RRC_Connection_Setup_Complete"
    except Exception:
        pass

    # ---------- 5. DL DCCH ----------
    try:
        dl_dcch = data.get("DL_DCCH_Message_element", {}) \
                      .get("dL_DCCH_Message.message_tree", {}) \
                      .get("c1_tree", {})
        if "dlInformationTransfer_element" in dl_dcch:
            return "DL_Information_Transfer"
        if "rrcConnectionRelease_element" in dl_dcch:
            return "RRC_Connection_Release"
    except Exception:
        pass

    return None


# ================= MAIN PROCESSOR =================

def process_pcap(input_pcap: str):
    TEMP_JSON = "lte_rrc_temp.json"
    OUTPUT_DIR = "packet_files"

    # --- Run TShark ---
    command = [
        tshark_path,
        "-r", input_pcap,
        "-Y", "lte_rrc",
        "-T", "json"
    ]

    with open(TEMP_JSON, "w") as f:
        result = subprocess.run(command, stdout=f, stderr=subprocess.PIPE, text=True)

    if result.returncode != 0:
        raise RuntimeError(result.stderr)

    # --- Prepare output ---
    if os.path.exists(OUTPUT_DIR):
        shutil.rmtree(OUTPUT_DIR)
    os.makedirs(OUTPUT_DIR)

    filename_tracker = {}
    generated = []

    with open(TEMP_JSON) as f:
        packets = json.load(f)

    for idx, packet in enumerate(packets, start=1):
        layers = packet.get("_source", {}).get("layers", {})
        
        # 1. Get LTE Data
        lte_rrc = layers.get("lte_rrc")
        if not lte_rrc:
            continue

        # 2. Get Relative Time (NEW STEP)
        frame_layer = layers.get("frame", {})
        relative_time = frame_layer.get("frame.time_relative", "unknown")

        # 3. Clean Data
        cleaned = clean_keys(lte_rrc)
        
        # 4. Insert Time into Cleaned Data (NEW STEP)
        # We insert it at the top of the dictionary
        cleaned = {"packet_time_relative": relative_time, **cleaned}

        # 5. Determine Filename
        base = get_packet_name(cleaned)

        if base:
            count = filename_tracker.get(base, 0)
            filename_tracker[base] = count + 1
            suffix = f"_v{count}" if count > 0 else ""
            filename = f"{base}{suffix}.json"
        else:
            filename = f"packet_{idx}.json"

        filepath = os.path.join(OUTPUT_DIR, filename)
        with open(filepath, "w") as out:
            json.dump(cleaned, out, indent=2)

        generated.append({
            "filename": filename,
            "packet_number": idx,
            "time_relative": relative_time
        })
        from database.models import insertPacket

        insertPacket(
            filename="xx",
            time=relative_time ,
            info=filename,
            json_content=json.dumps(cleaned)
        )

    return {
        "total_packets": len(generated),
        "files": generated,
        "output_dir": OUTPUT_DIR
    }


# ================= STANDALONE RUN =================

if __name__ == "__main__":
    # Ensure this filename matches your actual file
    result = process_pcap("Airtel-log's.pcap  .pcapng")
    models.createTables()
    print(json.dumps(result, indent=2))