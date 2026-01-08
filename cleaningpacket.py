import json
import os
import subprocess
import sys
import shutil

# ================= CONFIGURATION =================

# 1. Define possible paths for TShark
possible_paths = [
    "/Applications/Wireshark.app/Contents/MacOS/tshark", # Mac Standard
    r"C:\Program Files\Wireshark\tshark.exe",            # Windows Standard
    "/usr/bin/tshark",                                   # Linux Standard
    "tshark"                                             # System PATH
]

tshark_path = None
for path in possible_paths:
    if os.path.exists(path) or shutil.which(path):
        tshark_path = path if os.path.exists(path) else shutil.which(path)
        break

if not tshark_path:
    print("Error: Could not find TShark locally or in system PATH.")
    sys.exit(1)

print(f"Using TShark at: {tshark_path}")

# 2. Input/Output Config
input_pcap = "Airtel-log's.pcap  .pcapng"  # Ensure this matches your file name exactly!
temp_json_file = "lte_rrc_temp.json"
output_folder = "packet_files"
prefix_to_remove = "lte-rrc."

# ================= HELPER FUNCTIONS =================

def clean_keys(data):
    """Recursively removes the 'lte-rrc.' prefix from dictionary keys."""
    if isinstance(data, dict):
        new_dict = {}
        for key, value in data.items():
            new_key = key.replace(prefix_to_remove, "")
            new_dict[new_key] = clean_keys(value)
        return new_dict
    elif isinstance(data, list):
        return [clean_keys(item) for item in data]
    else:
        return data

def get_packet_name(data):
    """
    Analyzes the cleaned JSON data to determine the specific RRC message type
    and returns a descriptive base filename.
    """
    # 1. Check for SIB1 (SystemInformationBlockType1)
    # Path: BCCH_DL_SCH_Message -> message -> c1 -> systemInformationBlockType1
    try:
        bcch_msg = data.get('BCCH_DL_SCH_Message_element', {}) \
                       .get('bCCH_DL_SCH_Message.message_tree', {}) \
                       .get('c1_tree', {})
        
        if 'systemInformationBlockType1_element' in bcch_msg:
            sib1 = bcch_msg['systemInformationBlockType1_element']
            cell_id_raw = sib1.get('cellAccessRelatedInfo_element', {}).get('cellIdentity', 'unknown')
            cell_id_clean = cell_id_raw.replace(':', '')
            return f"SIB1_Cell_{cell_id_clean}"
            
        # 2. Check for Generic SystemInformation (SIB2, SIB3, etc.)
        elif 'systemInformation_element' in bcch_msg:
            sib_list = bcch_msg['systemInformation_element'] \
                       .get('criticalExtensions_tree', {}) \
                       .get('systemInformation_r8_element', {}) \
                       .get('sib_TypeAndInfo_tree', {})
            
            # Iterate through items to find specific SIBs
            found_sibs = []
            for key, item in sib_list.items():
                sib_item_tree = item.get('sib_TypeAndInfo_item_tree', {})
                if 'sib2_element' in sib_item_tree:
                    found_sibs.append("SIB2")
                elif 'sib3_element' in sib_item_tree:
                    found_sibs.append("SIB3")
                elif 'sib4_element' in sib_item_tree:
                    found_sibs.append("SIB4")
                elif 'sib5_element' in sib_item_tree:
                    found_sibs.append("SIB5")
            
            if found_sibs:
                return "_".join(found_sibs) # Returns "SIB2" or "SIB2_SIB3" if bundled
    except Exception:
        pass 

    # 3. Check for Uplink CCCH (RRC Connection Request)
    try:
        ul_ccch = data.get('UL_CCCH_Message_element', {}) \
                      .get('uL_CCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        if 'rrcConnectionRequest_element' in ul_ccch:
            return "RRC_Connection_Request"
    except Exception:
        pass

    # 4. Check for Downlink CCCH (RRC Connection Setup)
    try:
        dl_ccch = data.get('DL_CCCH_Message_element', {}) \
                      .get('dL_CCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        if 'rrcConnectionSetup_element' in dl_ccch:
            return "RRC_Connection_Setup"
    except Exception:
        pass

    # 5. Check for Uplink DCCH (RRC Connection Setup Complete)
    try:
        ul_dcch = data.get('UL_DCCH_Message_element', {}) \
                      .get('uL_DCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        if 'rrcConnectionSetupComplete_element' in ul_dcch:
            return "RRC_Connection_Setup_Complete"
    except Exception:
        pass

    # 6. Check for Downlink DCCH (DL Information Transfer & Release)
    try:
        dl_dcch = data.get('DL_DCCH_Message_element', {}) \
                      .get('dL_DCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        
        if 'dlInformationTransfer_element' in dl_dcch:
            return "DL_Information_Transfer"
        
        if 'rrcConnectionRelease_element' in dl_dcch:
            return "RRC_Connection_Release"
    except Exception:
        pass

    # Return None if no specific type is matched
    return None

# ================= MAIN EXECUTION =================

# --- Step 1: Run TShark ---
print("Step 1: Running TShark to extract LTE RRC data...")

command = [
    tshark_path,
    "-r", input_pcap,
    "-Y", "lte_rrc",  # Filter for LTE RRC only
    "-T", "json"      # Output format
]

try:
    with open(temp_json_file, "w") as outfile:
        result = subprocess.run(command, stdout=outfile, stderr=subprocess.PIPE, text=True)
        
    if result.returncode != 0:
        print(f"Error running TShark:\n{result.stderr}")
        sys.exit(1)
    else:
        print("TShark finished successfully.")

except FileNotFoundError:
    print(f"Error: Could not find TShark at {tshark_path}")
    sys.exit(1)

# --- Step 2: Clean, Name, and Split ---
print("Step 2: Cleaning data and splitting into named files...")

if os.path.exists(output_folder):
    shutil.rmtree(output_folder) # Clear folder to avoid mixing old files
os.makedirs(output_folder)

# Dictionary to track duplicate filenames
# Example: {'SIB2': 1, 'RRC_Connection_Request': 3}
filename_tracker = {}

try:
    with open(temp_json_file, 'r') as f:
        all_packets = json.load(f)

    count = 0
    for i, packet in enumerate(all_packets):
        try:
            # Extract lte_rrc layer
            layers = packet.get('_source', {}).get('layers', {})
            lte_data = layers.get('lte_rrc')

            if lte_data:
                # Clean keys
                cleaned_data = clean_keys(lte_data)

                # Determine Filename
                base_name = get_packet_name(cleaned_data)
                
                if base_name:
                    # Handle Duplicates
                    if base_name in filename_tracker:
                        # If duplicate, increment counter and append vX
                        filename_tracker[base_name] += 1
                        final_filename = f"{base_name}_v{filename_tracker[base_name]}.json"
                    else:
                        # First time seeing this file
                        filename_tracker[base_name] = 0
                        final_filename = f"{base_name}.json"
                else:
                    # Fallback for unknown packets
                    final_filename = f"packet_{i+1}.json"

                # Save file
                file_path = os.path.join(output_folder, final_filename)
                with open(file_path, 'w') as out_f:
                    json.dump(cleaned_data, out_f, indent=2)
                
                print(f"Saved: {final_filename}")
                count += 1
                
        except Exception as e:
            print(f"Skipping packet {i+1} due to error: {e}")

    print(f"\nDone! Processed {count} packets.")
    print(f"Files are located in: {os.path.abspath(output_folder)}")

    # Optional: Clean up the huge temp JSON file
    # os.remove(temp_json_file)

except FileNotFoundError:
    print(f"Error: Could not read the generated JSON file {temp_json_file}.")
except json.JSONDecodeError:
    print("Error: The output from TShark was not valid JSON.")