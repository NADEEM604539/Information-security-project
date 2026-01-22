import pickle
import pandas as pd
from sklearn.preprocessing import StandardScaler
import numpy as np

# Load the test dataset
test_data = pd.read_csv('../datasets/KDDTest+.txt', header=None)

# Define feature columns
feature_names = [
    'dur', 'proto', 'service', 'state', 'spkts', 'dpkts', 'sbytes', 'dbytes', 
    'rate', 'sttl', 'dttl', 'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 
    'dinpkt', 'sjit', 'djit', 'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 
    'synack', 'ackdat', 'smean', 'dmean', 'trans_depth', 'response_body_len', 
    'ct_srv_src', 'ct_state_ttl', 'ct_dst_ltm', 'ct_src_dport_ltm', 
    'ct_dst_sport_ltm', 'ct_dst_src_ltm', 'is_ftp_login', 'ct_ftp_cmd', 
    'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst', 'is_sm_ips_ports', 'attack_type'
]

test_data.columns = feature_names

# Filter for Botnet attacks
botnet_data = test_data[test_data['attack_type'].str.contains('Botnet', case=False, na=False)]
print(f"Botnet samples: {len(botnet_data)}")

if len(botnet_data) == 0:
    print("No Botnet samples found, checking attack types...")
    print(test_data['attack_type'].unique())
    exit(1)

# Load the scaler fitted on training data
with open('../models/unswnb15_scaler.pkl', 'rb') as f:
    scaler = pickle.load(f)

# Calculate mean of Botnet samples
botnet_means = botnet_data.iloc[:, :-1].mean()
print("\nBotnet Feature Means (raw):")
print(botnet_means)

# Apply scaling to the means
botnet_means_array = botnet_means.values.reshape(1, -1)
botnet_scaled = scaler.transform(botnet_means_array)[0]

print("\nBotnet Scaled Values (for JavaScript):")
for i, feature in enumerate(feature_names[:-1]):
    print(f"newData['{feature}'] = {botnet_scaled[i]};")
