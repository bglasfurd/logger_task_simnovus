import json
import os
import subprocess
import shutil
import sys
from database import models
from database.queries import insertPacket
# ================= CONFIGURATION =================
 
# Update these paths to match your actual file location
INPUT_PCAP = "backend/4G-5Glog.pcapng"
OUTPUT_DIR = "packet_files"
TEMP_JSON = "combined_rrc_temp.json"
 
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
    print("Error: Could not find TShark locally or in system PATH.")
    # sys.exit(1)
else:
    print(f"Using TShark at: {tshark_path}")
 
# ================= HELPER FUNCTIONS =================
 
def clean_keys(data, prefix):
    """Recursively remove a specific prefix (e.g., 'lte-rrc.' or 'nr-rrc.')"""
    if isinstance(data, dict):
        return {
            key.replace(prefix, ""): clean_keys(value, prefix)
            for key, value in data.items()
        }
    elif isinstance(data, list):
        return [clean_keys(item, prefix) for item in data]
    return data
 
def get_packet_name(data, protocol_type):
    """
    Decide filename based on the protocol content.
    Includes specific logic to split SIBs by number (SIB2, SIB3, etc).
    """
    prefix = "NR_" if protocol_type == "nr" else "LTE_"
    
    # List of common RRC containers
    containers = [
        "BCCH_BCH_Message_element",      # MIB
        "BCCH_DL_SCH_Message_element",   # SIBs
        "UL_CCCH_Message_element",       # Connection Request / Resume
        "DL_CCCH_Message_element",       # Connection Setup / Reject
        "UL_DCCH_Message_element",       # Measurement Reports, Setup Complete
        "DL_DCCH_Message_element",       # Reconfig, Release, Security Mode
        "PCCH_Message_element"           # Paging
    ]
 
    for container in containers:
        if container not in data:
            continue
            
        root = data[container]
        
        # --- SPECIAL HANDLING: SYSTEM INFORMATION (SIB1, SIB2, SIB3...) ---
        if container == "BCCH_DL_SCH_Message_element":
            try:
                # Find the c1 tree
                msg_tree = root.get("message_tree", {})
                if not msg_tree and protocol_type == "lte":
                    # Fallback for some LTE captures
                    keys = [k for k in root.keys() if "message_tree" in k]
                    if keys: msg_tree = root[keys[0]]
                
                c1_tree = msg_tree.get("c1_tree", {})
 
                # 1. SIB1 Identification
                if "systemInformationBlockType1_element" in c1_tree:
                    sib1 = c1_tree["systemInformationBlockType1_element"]
                    cell_id = "unknown"
                    
                    if protocol_type == "nr":
                        cell_id = sib1.get("cellAccessRelatedInfo_element", {}) \
                            .get("plmn_IdentityInfoList_tree", {}) \
                            .get("Item 0", {}).get("PLMN_IdentityInfo_element", {}) \
                            .get("cellIdentity", "unknown").replace(":", "")
                    else:
                        cell_id = sib1.get("cellAccessRelatedInfo_element", {}) \
                            .get("cellIdentity", "unknown").replace(":", "")
                    
                    return f"{prefix}SIB1_Cell_{cell_id}"
                
                # 2. Generic SIB Identification (SIB2, SIB3, etc.)
                if "systemInformation_element" in c1_tree:
                    sys_info = c1_tree["systemInformation_element"]
                    
                    # Dig deeper to find the SIB Type
                    found_sibs = []
                    try:
                        # Path: criticalExtensions -> systemInformation_r8 -> sib_TypeAndInfo
                        crit_ext = sys_info.get("criticalExtensions_tree", {})
                        
                        # Find the node containing the SIB list
                        # In LTE it is usually "systemInformation_r8_element" -> "sib_TypeAndInfo_tree"
                        sib_list_node = None
                        
                        # Search recursively in criticalExtensions for 'sib_TypeAndInfo_tree'
                        def find_key(d, target):
                            if target in d: return d[target]
                            for k, v in d.items():
                                if isinstance(v, dict):
                                    res = find_key(v, target)
                                    if res: return res
                            return None
 
                        sib_list_node = find_key(crit_ext, "sib_TypeAndInfo_tree")
 
                        if sib_list_node:
                            # Iterate through items (Item 0, Item 1...)
                            for item_val in sib_list_node.values():
                                # Look for keys like "sib2_element", "sib3_element"
                                # Often nested in "sib_TypeAndInfo_item_tree"
                                
                                # We'll just scan all keys in this item structure
                                def extract_sib_names(node):
                                    names = []
                                    if isinstance(node, dict):
                                        for k, v in node.items():
                                            if k.endswith("_element") and "sib" in k.lower():
                                                # e.g., "sib2_element" -> "SIB2"
                                                names.append(k.replace("_element", "").upper())
                                            else:
                                                names.extend(extract_sib_names(v))
                                    return names
 
                                found_sibs.extend(extract_sib_names(item_val))
                    except:
                        pass
                    
                    if found_sibs:
                        # Sort and join (e.g., LTE_SIB2_SIB3)
                        unique_sibs = sorted(list(set(found_sibs)))
                        return f"{prefix}" + "_".join(unique_sibs)
                    
                    # Fallback if we couldn't parse the specific SIB number
                    return f"{prefix}SystemInformation"
 
            except: pass
 
        # --- SPECIAL HANDLING: MIB ---
        if container == "BCCH_BCH_Message_element":
            return f"{prefix}MIB"
 
        # --- DYNAMIC CATCH-ALL ---
        try:
            msg_tree = root.get("message_tree", {})
            if not msg_tree and protocol_type == "lte":
                 keys = [k for k in root.keys() if "message_tree" in k]
                 if keys: msg_tree = root[keys[0]]
 
            c1_tree = msg_tree.get("c1_tree", {})
            
            if c1_tree:
                for key in c1_tree.keys():
                    if key.endswith("_element"):
                        raw_name = key.replace("_element", "")
                        
                        # Clean up formatting
                        if raw_name.startswith("rrc"):
                            if len(raw_name) > 3:
                                raw_name = "RRC" + raw_name[3].upper() + raw_name[4:]
                            else:
                                raw_name = raw_name.upper()
                        else:
                            raw_name = raw_name[0].upper() + raw_name[1:]
                            
                        return f"{prefix}{raw_name}"
        except:
            pass
 
    return None
 
# ================= MAIN PROCESSOR =================
 
def process_pcap(input_file):
    
    # 1. Run TShark
    if input_file.endswith(".pcap") or input_file.endswith(".pcapng"):
        print(f"Step 1: extracting packets from {input_file}...")
        command = [
            tshark_path,
            "-r", input_file,
            "-Y", "lte_rrc || nr-rrc",
            "-T", "json"
        ]
        with open(TEMP_JSON, "w") as f:
            result = subprocess.run(command, stdout=f, stderr=subprocess.PIPE, text=True)
        
        if result.returncode != 0:
            raise RuntimeError(f"TShark Error: {result.stderr}")
        
        json_source = TEMP_JSON
    else:
        print(f"Step 1: Reading existing JSON file {input_file}...")
        json_source = input_file
 
    # 2. Prepare Output Directory
    if os.path.exists(OUTPUT_DIR):
        shutil.rmtree(OUTPUT_DIR)
    os.makedirs(OUTPUT_DIR)
 
    filename_tracker = {}
    generated = []
    count = 0
 
    # 3. Process Packets
    print("Step 2: Processing and splitting packets...")
    try:
        with open(json_source, "r") as f:
            packets = json.load(f)
    except Exception as e:
        print(f"Error reading JSON: {e}")
        return
 
    for idx, packet in enumerate(packets, start=1):
        layers = packet.get("_source", {}).get("layers", {})
        
        # Detect Protocol
        protocol_data = None
        protocol_type = None
        clean_prefix = ""
 
        if "nr-rrc" in layers:
            protocol_data = layers["nr-rrc"]
            protocol_type = "nr"
            clean_prefix = "nr-rrc."
        elif "lte_rrc" in layers:
            protocol_data = layers["lte_rrc"]
            protocol_type = "lte"
            clean_prefix = "lte-rrc."
        
        if not protocol_data:
            continue
 
        # Metadata
        frame_layer = layers.get("frame", {})
        relative_time = frame_layer.get("frame.time_relative", "unknown")
 
        # Cleaning
        cleaned = clean_keys(protocol_data, clean_prefix)
        
        final_data = {
            "packet_type": protocol_type.upper(),
            "packet_time_relative": relative_time,
            **cleaned
        }
 
        # Naming
        base = get_packet_name(final_data, protocol_type)
 
        if base:
            ver = filename_tracker.get(base, 0)
            filename_tracker[base] = ver + 1
            suffix = f"_v{ver}" if ver > 0 else ""
            filename = f"{base}{suffix}.json"
        else:
            filename = f"{protocol_type.upper()}_Unknown_Packet_{idx}.json"
 
        # Saving
        filepath = os.path.join(OUTPUT_DIR, filename)
        with open(filepath, "w") as out:
            json.dump(final_data, out, indent=2)

        generated.append({
            "filename": filename,
            "packet_number": idx,
            "time_relative": relative_time,
            "json_content":json.dumps(final_data)
        })    
        insertPacket(
            filename="xx",
            time=relative_time ,
            info=filename,
            json_content=json.dumps(final_data)
        )
        
        print(f"Saved: {filename}")
        count += 1
 
    print(f"\nDone! Processed {count} packets.")
    print(f"Files saved in: {os.path.abspath(OUTPUT_DIR)}")
    return {
        "total_packets": len(generated),
        "files": generated,
        "output_dir": OUTPUT_DIR
    }
 
# ================= RUNNER =================
 
if __name__ == "__main__":
    try:
        models.createTables()
        process_pcap(INPUT_PCAP)
    except Exception as e:
        print(f"\nCritical Error: {e}")