import pickle
import pandas as pd
import numpy as np

# Load the test dataset - UNSW-NB15 format
test_data = pd.read_csv('../datasets/UNSW_NB15_testing-set.csv')
print("Dataset shape:", test_data.shape)
print("Columns:", test_data.columns.tolist())

# Use the existing columns (should have 'Label' for attack type)

# Load the scaler fitted on training data
with open('../models/unswnb15_scaler.pkl', 'rb') as f:
    scaler = pickle.load(f)

print("Scaler mean:", scaler.mean_)
print("\nScaler scale (std):", scaler.scale_)
print("\nTotal features:", len(scaler.mean_))

# Get all attack types
attack_types = test_data['Label'].unique()
print("\nAvailable attack types:")
for att in attack_types:
    count = len(test_data[test_data['Label'] == att])
    print(f"  {att}: {count} samples")

# Extract each attack type
attack_patterns = {}
feature_names = [col for col in test_data.columns if col not in ['Label', ' Label']]
print(f"\nFeature count: {len(feature_names)}")

for attack in ['Normal', 'DoS', 'Probe', 'R2L', 'U2R', 'Botnet']:
    attack_data = test_data[test_data['Label'] == attack]
    if len(attack_data) > 0:
        # Get means of raw features
        raw_means = attack_data[feature_names].mean().values.reshape(1, -1)
        # Apply scaling
        scaled_means = scaler.transform(raw_means)[0]
        attack_patterns[attack] = scaled_means
        print(f"\n{'='*60}")
        print(f"{attack} - {len(attack_data)} samples")
        print(f"{'='*60}")
        for i, feature in enumerate(feature_names):
            print(f"newData['{feature}'] = {scaled_means[i]};")

# Also print the range of scaled values for reference
print(f"\n{'='*60}")
print("FEATURE STATISTICS (Scaled)")
print(f"{'='*60}")
for i, feature in enumerate(feature_names):
    all_values = []
    for attack, scaled_vals in attack_patterns.items():
        all_values.append(scaled_vals[i])
    min_val = min(all_values)
    max_val = max(all_values)
    print(f"{feature}: [{min_val:.4f}, {max_val:.4f}]")
