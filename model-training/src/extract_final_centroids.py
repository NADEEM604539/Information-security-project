"""
Extract centroid values from correctly predicted samples
using the new improved final model
"""

import os
import pandas as pd
import numpy as np
import joblib

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TEST_PATH = os.path.join(BASE_DIR, "datasets/UNSW_NB15_testing-set.csv")
MODEL_PATH = os.path.join(BASE_DIR, "models/xgb_unswnb15_final_model.pkl")
SCALER_PATH = os.path.join(BASE_DIR, "models/unswnb15_final_scaler.pkl")

SELECTED_FEATURES = [
    'dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
    'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss',
    'sinpkt', 'dinpkt', 'sjit', 'djit', 'swin', 'stcpb',
    'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean',
    'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src',
    'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
    'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login',
    'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst',
    'is_sm_ips_ports'
]

def map_attack_type(attack_name):
    if pd.isna(attack_name):
        return 'Normal'
    attack_str = str(attack_name).lower().strip()
    if attack_str == 'normal' or attack_str == '0':
        return 'Normal'
    elif 'dos' in attack_str:
        return 'DoS'
    elif 'probe' in attack_str or 'reconnaissance' in attack_str:
        return 'Probe'
    elif 'backdoor' in attack_str or 'trojan' in attack_str or 'worm' in attack_str or 'botnet' in attack_str or 'generic' in attack_str:
        return 'Botnet'
    elif 'shellcode' in attack_str or 'rootkit' in attack_str or 'privilege' in attack_str:
        return 'U2R'
    else:
        return 'R2L'

ATTACK_MAPPING = {'Normal': 0, 'DoS': 1, 'Probe': 2, 'R2L': 3, 'U2R': 4, 'Botnet': 5}
CLASS_LABELS = {v: k for k, v in ATTACK_MAPPING.items()}

print("=" * 80)
print("EXTRACTING CENTROIDS FROM NEW FINAL MODEL")
print("=" * 80)

# Load data
test_df = pd.read_csv(TEST_PATH)
model = joblib.load(MODEL_PATH)
scaler = joblib.load(SCALER_PATH)

# Prepare test data
X_test = test_df[SELECTED_FEATURES].copy()
X_test = X_test.apply(pd.to_numeric, errors='coerce').fillna(0)
X_test = pd.concat([X_test, pd.DataFrame(0, index=X_test.index, columns=['padding_0', 'padding_1'])], axis=1)

# Map attacks and scale
test_df['attack_category'] = test_df['attack_cat'].apply(map_attack_type)
y_test = test_df['attack_category'].map(ATTACK_MAPPING)

X_test_scaled = scaler.transform(X_test)

# Get predictions
y_pred = model.predict(X_test_scaled)

# Extract centroids for each class
print("\nExtracting centroids from correctly predicted samples:\n")

centroid_values = {}

for class_id in range(6):
    class_name = CLASS_LABELS[class_id]
    
    # Get correctly predicted samples
    mask_true = (y_test == class_id)
    mask_pred = (y_pred == class_id)
    correctly_predicted = mask_true & mask_pred
    
    correct_count = np.sum(correctly_predicted)
    total_count = np.sum(mask_true)
    accuracy = (correct_count / total_count * 100) if total_count > 0 else 0
    
    # Extract centroid (mean of correctly predicted samples)
    if correct_count > 0:
        centroid = X_test_scaled[correctly_predicted].mean(axis=0)
    else:
        centroid = X_test_scaled[mask_true].mean(axis=0) if total_count > 0 else np.zeros(41)
    
    centroid_values[class_name] = centroid
    
    print(f"{'=' * 80}")
    print(f"{class_name} (Class {class_id}) - {correct_count:,} / {total_count:,} correct ({accuracy:.1f}%)")
    print(f"{'=' * 80}")
    
    # Print as JavaScript assignments
    print(f"\n// {class_name} - Centroid from {correct_count:,} correctly predicted samples ({accuracy:.1f}% accuracy)")
    for i, feature in enumerate(['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
                                  'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss',
                                  'sinpkt', 'dinpkt', 'sjit', 'djit', 'swin', 'stcpb',
                                  'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean',
                                  'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src',
                                  'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
                                  'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login',
                                  'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst',
                                  'is_sm_ips_ports', 'padding_0', 'padding_1']):
        print(f"newData['{feature}'] = {centroid[i]};")
    
    print()

# Save centroids as JSON
import json
centroids_json = {}
feature_names = ['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate',
                 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss',
                 'sinpkt', 'dinpkt', 'sjit', 'djit', 'swin', 'stcpb',
                 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean',
                 'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src',
                 'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm',
                 'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login',
                 'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst',
                 'is_sm_ips_ports', 'padding_0', 'padding_1']

for class_name, centroid in centroid_values.items():
    centroids_json[class_name] = {feature_names[i]: float(centroid[i]) for i in range(len(centroid))}

with open(os.path.join(BASE_DIR, 'final_centroids.json'), 'w') as f:
    json.dump(centroids_json, f, indent=2)

print("\n" + "=" * 80)
print("✅ CENTROIDS EXTRACTED AND SAVED")
print("=" * 80)
print(f"\nCentroids saved to: final_centroids.json")
print("\nNext: Update frontend preset buttons with these values")
