import os
import json
from database.models import createTables

# Configuration: Set this to the folder containing your packet files
folder_path = 'packet_files' 

def get_new_filename(data):
    """
    Analyzes the JSON structure to determine the RRC message type
    and returns a new filename.
    """
    
    # 1. Check for SIB1 (SystemInformationBlockType1)
    # Path: BCCH_DL_SCH_Message -> message -> c1 -> systemInformationBlockType1
    try:
        bcch_msg = data.get('BCCH_DL_SCH_Message_element', {}) \
                       .get('bCCH_DL_SCH_Message.message_tree', {}) \
                       .get('c1_tree', {})
        
        if 'systemInformationBlockType1_element' in bcch_msg:
            # Extract Cell Identity to distinguish duplicates
            sib1 = bcch_msg['systemInformationBlockType1_element']
            cell_id_raw = sib1.get('cellAccessRelatedInfo_element', {}).get('cellIdentity', 'unknown')
            # Clean up hex string (remove colons)
            cell_id_clean = cell_id_raw.replace(':', '')
            return f"SIB1_Cell_{cell_id_clean}.json"
            
        # 2. Check for SystemInformation (SIB2, SIB3, etc.)
        # Path: BCCH_DL_SCH_Message -> message -> c1 -> systemInformation -> criticalExtensions -> r8 -> sib_TypeAndInfo
        elif 'systemInformation_element' in bcch_msg:
            sib_list = bcch_msg['systemInformation_element'] \
                       .get('criticalExtensions_tree', {}) \
                       .get('systemInformation_r8_element', {}) \
                       .get('sib_TypeAndInfo_tree', {})
            
            # Iterate through items to find specific SIBs
            for key, item in sib_list.items():
                sib_item_tree = item.get('sib_TypeAndInfo_item_tree', {})
                if 'sib2_element' in sib_item_tree:
                    return "SIB2.json"
                if 'sib3_element' in sib_item_tree:
                    return "SIB3.json"
                # Add more SIBs here if needed (sib4, sib5, etc.)

    except Exception:
        pass # Fall through if structure doesn't match

    # 3. Check for Uplink CCCH (RRC Connection Request)
    try:
        ul_ccch = data.get('UL_CCCH_Message_element', {}) \
                      .get('uL_CCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        
        if 'rrcConnectionRequest_element' in ul_ccch:
            return "RRC_Connection_Request.json"
    except Exception:
        pass

    # 4. Check for Downlink CCCH (RRC Connection Setup)
    try:
        dl_ccch = data.get('DL_CCCH_Message_element', {}) \
                      .get('dL_CCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        
        if 'rrcConnectionSetup_element' in dl_ccch:
            return "RRC_Connection_Setup.json"
    except Exception:
        pass

    # 5. Check for Uplink DCCH (RRC Connection Setup Complete)
    try:
        ul_dcch = data.get('UL_DCCH_Message_element', {}) \
                      .get('uL_DCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        
        if 'rrcConnectionSetupComplete_element' in ul_dcch:
            return "RRC_Connection_Setup_Complete.json"
    except Exception:
        pass

    # 6. Check for Downlink DCCH (DL Information Transfer & Release)
    try:
        dl_dcch = data.get('DL_DCCH_Message_element', {}) \
                      .get('dL_DCCH_Message.message_tree', {}) \
                      .get('c1_tree', {})
        
        # DL Information Transfer
        if 'dlInformationTransfer_element' in dl_dcch:
            return "DL_Information_Transfer.json"
        
        # RRC Connection Release
        if 'rrcConnectionRelease_element' in dl_dcch:
            return "RRC_Connection_Release.json"
            
    except Exception:
        pass

    return None

def main():
    print(f"Scanning folder: {os.path.abspath(folder_path)}...\n")
    
    for filename in os.listdir(folder_path):
        if not filename.endswith('.json') or filename == "rename_packets.py":
            continue

        file_path = os.path.join(folder_path, filename)

        try:
            with open(file_path, 'r') as f:
                data = json.load(f)
            
            new_name = get_new_filename(data)

            if new_name:
                new_path = os.path.join(folder_path, new_name)
                
                # Prevent overwriting if multiple files resolve to the same name (e.g. generic SIB2)
                if os.path.exists(new_path) and new_name != filename:
                    print(f"[SKIP] Target exists: {filename} -> {new_name}")
                elif new_name != filename:
                    os.rename(file_path, new_path)
                    print(f"[OK] Renamed: {filename} -> {new_name}")
                else:
                    print(f"[INFO] Already named correctly: {filename}")
            else:
                print(f"[WARN] Unknown packet type: {filename}")

        except json.JSONDecodeError:
            print(f"[ERR] Could not parse JSON: {filename}")
        except Exception as e:
            print(f"[ERR] Error processing {filename}: {e}")

if __name__ == "__main__":
    createTables()
    main()