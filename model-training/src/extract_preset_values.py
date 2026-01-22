import pandas as pd
import numpy as np
import pickle
import joblib
from sklearn.preprocessing import StandardScaler, LabelEncoder
import warnings
warnings.filterwarnings('ignore')

print("="*80)
print("EXTRACTING CENTROID VALUES FROM CORRECTLY PREDICTED SAMPLES")
print("="*80)

# Load test data
test_data = pd.read_csv('../datasets/UNSW_NB15_testing-set.csv')
print(f"\nTest dataset shape: {test_data.shape}")

# Load the trained scaler and model
scaler = joblib.load('../models/unswnb15_scaler.pkl')
model = joblib.load('../models/xgb_unswnb15_multiclass_model.pkl')
feature_columns = joblib.load('../models/unswnb15_feature_columns.pkl')
categorical_encoders = joblib.load('../models/unswnb15_categorical_encoders.pkl')

print(f"Model loaded successfully")
print(f"Feature columns count: {len(feature_columns)}")

# Attack mapping from dataset to model classes
attack_mapping = {
    0: ('Normal', 'Normal'),
    1: ('DoS', 'DoS'),
    2: ('Probe', 'Reconnaissance'),
    3: ('R2L', 'Exploits'),
    4: ('U2R', 'Shellcode'),
    5: ('Botnet', 'Generic')
}

# Preprocess test data similar to training
categorical_cols = ['proto', 'service', 'state']
numeric_cols = [col for col in test_data.columns if col not in ['id', 'label', 'attack_cat'] + categorical_cols]

# First, encode categorical features
X_test = test_data[numeric_cols + categorical_cols].copy()
for col in categorical_cols:
    if col in categorical_encoders:
        X_test[col] = categorical_encoders[col].transform(X_test[col].astype(str))
    else:
        print(f"Warning: No encoder for {col}")

# Now X_test should only have numeric columns (categorical already encoded)
# Drop categorical cols and only keep numeric
X_test_numeric = test_data[numeric_cols].copy()

# Add categorical columns that were encoded
for col in categorical_cols:
    if col in categorical_encoders:
        X_test_numeric[col] = categorical_encoders[col].transform(test_data[col].astype(str))

# Ensure 41 features by adding padding if needed
if X_test_numeric.shape[1] < 41:
    padding = 41 - X_test_numeric.shape[1]
    for i in range(padding):
        X_test_numeric[f'padding_{i}'] = 0
elif X_test_numeric.shape[1] > 41:
    X_test_numeric = X_test_numeric.iloc[:, :41]

# Scale features using the fitted scaler
X_test_scaled = scaler.transform(X_test_numeric)

# Create attack_category mapping for ground truth
attack_cat_mapping = {}
for class_id, (model_name, dataset_name) in attack_mapping.items():
    attack_cat_mapping[dataset_name] = class_id

y_test_true = test_data['attack_cat'].map(attack_cat_mapping).values

# Get predictions
print("\nGenerating predictions on test set...")
y_test_pred = model.predict(X_test_scaled)
y_test_pred_proba = model.predict_proba(X_test_scaled)

# Extract centroids from correctly predicted samples
print("\nExtracting centroids from correctly predicted samples...")
print("="*80)

centroids = {}
feature_names = feature_columns

for class_id, (model_name, dataset_name) in attack_mapping.items():
    # Get correctly predicted samples for this class
    correctly_predicted_mask = (y_test_true == class_id) & (y_test_pred == class_id)
    correct_count = correctly_predicted_mask.sum()
    
    if correct_count > 0:
        # Get scaled features of correctly predicted samples
        correct_samples_scaled = X_test_scaled[correctly_predicted_mask]
        # Compute centroid (mean of scaled features)
        centroid = correct_samples_scaled.mean(axis=0)
        centroids[model_name] = centroid
        
        # Accuracy for this class
        total_class_samples = (y_test_true == class_id).sum()
        accuracy = correct_count / total_class_samples * 100 if total_class_samples > 0 else 0
        
        print(f"\n{model_name.upper()} (Class {class_id}) - {dataset_name}")
        print(f"  Total samples: {total_class_samples}")
        print(f"  Correctly predicted: {correct_count}")
        print(f"  Accuracy: {accuracy:.2f}%")
        print(f"  Centroid values (scaled):")
        for i, feature in enumerate(feature_names[:10]):  # Show first 10
            print(f"    {feature}: {centroid[i]:.6f}")
        print(f"    ... (showing first 10 of {len(feature_names)} features)")
        
        # Print full JavaScript code for frontend
        print(f"\n  JavaScript code for frontend:")
        print(f"  const {model_name.lower()}Data = {{")
        for i, feature in enumerate(feature_names):
            print(f"    '{feature}': {centroid[i]},")
        print(f"  }};")
    else:
        print(f"\n{model_name.upper()} (Class {class_id}) - NO CORRECTLY PREDICTED SAMPLES")

# Print summary statistics
print(f"\n{'='*80}")
print("CENTROID SUMMARY")
print(f"{'='*80}")

for class_id, (model_name, dataset_name) in attack_mapping.items():
    if model_name in centroids:
        centroid = centroids[model_name]
        print(f"\n{model_name}:")
        print(f"  Mean: {centroid.mean():.6f}")
        print(f"  Std: {centroid.std():.6f}")
        print(f"  Min: {centroid.min():.6f}")
        print(f"  Max: {centroid.max():.6f}")
