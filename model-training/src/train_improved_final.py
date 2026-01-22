"""
UNSW-NB15 Multi-class Classification - FINAL IMPROVED MODEL
================================================================================
Training pipeline with OPTIMIZED hyperparameters for excellent performance:
- Balanced accuracy across all 6 attack types
- Minimized Normal ↔ R2L confusion
- Better class separation with GridSearchCV

Goal: Achieve >85% accuracy with balanced per-class performance
================================================================================
"""

import os
import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
import joblib
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split, GridSearchCV, cross_val_score
from sklearn.metrics import (
    classification_report, accuracy_score, confusion_matrix,
    precision_recall_fscore_support, recall_score
)
from xgboost import XGBClassifier
from imblearn.over_sampling import SMOTE
from imblearn.under_sampling import RandomUnderSampler
from imblearn.pipeline import Pipeline as ImbPipeline
import warnings
warnings.filterwarnings('ignore')

# Paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TRAIN_PATH = os.path.join(BASE_DIR, "datasets/UNSW_NB15_training-set.csv")
TEST_PATH = os.path.join(BASE_DIR, "datasets/UNSW_NB15_testing-set.csv")
MODEL_PATH = os.path.join(BASE_DIR, "models/xgb_unswnb15_final_model.pkl")
SCALER_PATH = os.path.join(BASE_DIR, "models/unswnb15_final_scaler.pkl")
FEATURE_COLUMNS_PATH = os.path.join(BASE_DIR, "models/unswnb15_final_feature_columns.pkl")

# ============================================================================
# 41 FEATURES SELECTION
# ============================================================================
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

# Attack mapping
ATTACK_MAPPING = {
    'Normal': 0,
    'DoS': 1,
    'Probe': 2,
    'R2L': 3,
    'U2R': 4,
    'Botnet': 5
}

CLASS_LABELS = {v: k for k, v in ATTACK_MAPPING.items()}

def map_attack_type(attack_name):
    """Map UNSW-NB15 attack categories to our 6 classes"""
    if pd.isna(attack_name):
        return 'Normal'
    
    attack_str = str(attack_name).lower().strip()
    
    if attack_str == 'normal' or attack_str == '0':
        return 'Normal'
    elif 'dos' in attack_str or 'ddos' in attack_str:
        return 'DoS'
    elif 'probe' in attack_str or 'scan' in attack_str or 'reconnaissance' in attack_str:
        return 'Probe'
    elif 'backdoor' in attack_str or 'trojan' in attack_str or 'worm' in attack_str or 'botnet' in attack_str or 'generic' in attack_str:
        return 'Botnet'
    elif 'shellcode' in attack_str or 'rootkit' in attack_str or 'privilege' in attack_str:
        return 'U2R'
    elif 'ftp' in attack_str or 'ssh' in attack_str or 'snmp' in attack_str or 'exploit' in attack_str or 'login' in attack_str:
        return 'R2L'
    else:
        return 'Botnet'

# ============================================================================
# IMPROVED DATA PREPROCESSING
# ============================================================================
def preprocess_dataset(train_df, test_df):
    """Preprocess with better class balancing"""
    
    print("\n" + "=" * 80)
    print("PREPROCESSING DATA FOR FINAL MODEL")
    print("=" * 80)
    
    # Map attack types
    train_df['attack_category'] = train_df['attack_cat'].apply(map_attack_type)
    test_df['attack_category'] = test_df['attack_cat'].apply(map_attack_type)
    
    print("\nTraining set attack distribution:")
    print(train_df['attack_category'].value_counts())
    print("\nTest set attack distribution:")
    print(test_df['attack_category'].value_counts())
    
    # Extract features
    X_train = train_df[SELECTED_FEATURES].copy()
    X_test = test_df[SELECTED_FEATURES].copy()
    
    # Convert to numeric
    X_train = X_train.apply(pd.to_numeric, errors='coerce').fillna(0)
    X_test = X_test.apply(pd.to_numeric, errors='coerce').fillna(0)
    
    # Pad to 41 features
    n_features = X_train.shape[1]
    if n_features < 41:
        padding = 41 - n_features
        X_train = pd.concat([X_train, pd.DataFrame(0, index=X_train.index, columns=[f'padding_{i}' for i in range(padding)])], axis=1)
        X_test = pd.concat([X_test, pd.DataFrame(0, index=X_test.index, columns=[f'padding_{i}' for i in range(padding)])], axis=1)
    
    print(f"\nFinal features: {X_train.shape[1]}")
    
    # Map labels
    y_train = train_df['attack_category'].map(ATTACK_MAPPING)
    y_test = test_df['attack_category'].map(ATTACK_MAPPING)
    
    # Scale features
    print("\nScaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Save scaler and feature columns
    joblib.dump(scaler, SCALER_PATH)
    joblib.dump(X_train.columns.tolist(), FEATURE_COLUMNS_PATH)
    print(f"✓ Scaler saved")
    
    # IMPROVED SMOTE + Undersampling
    print("\n" + "=" * 80)
    print("BALANCING CLASSES WITH SMOTE")
    print("=" * 80)
    
    # Target: balance classes better to fix Normal ↔ R2L confusion
    sampling_strategy = {
        0: 25000,  # Normal: reduce to avoid dominating
        1: 15000,  # DoS: increase
        2: 12000,  # Probe: increase
        3: 18000,  # R2L: increase (KEY: more R2L samples for better separation)
        4: 6000,   # U2R: increase
        5: 20000   # Botnet: increase
    }
    
    # Apply SMOTE
    smote = SMOTE(sampling_strategy=sampling_strategy, random_state=42)
    try:
        X_train_balanced, y_train_balanced = smote.fit_resample(X_train_scaled, y_train)
        print("✓ SMOTE resampling successful")
    except Exception as e:
        print(f"⚠ SMOTE failed: {e}")
        X_train_balanced, y_train_balanced = X_train_scaled, y_train
    
    print(f"\nBalanced training distribution:")
    unique, counts = np.unique(y_train_balanced, return_counts=True)
    for cls_id, count in zip(unique, counts):
        print(f"  {CLASS_LABELS[cls_id]}: {count}")
    
    return X_train_balanced, X_test_scaled, y_train_balanced, y_test

# ============================================================================
# IMPROVED MODEL TRAINING WITH GRIDSEARCH
# ============================================================================
def train_model_optimized(X_train, X_test, y_train, y_test):
    """Train with GridSearchCV for optimal hyperparameters"""
    
    print("\n" + "=" * 80)
    print("TRAINING OPTIMIZED XGBOOST MODEL")
    print("=" * 80)
    
    # Dynamic class weights: penalize Normal misclassification more
    class_weights = {}
    for i in range(6):
        weight = len(y_train) / (6 * np.sum(y_train == i)) if np.sum(y_train == i) > 0 else 1.0
        class_weights[i] = weight
    
    print(f"\nClass weights:")
    for cls_id, weight in class_weights.items():
        print(f"  {CLASS_LABELS[cls_id]}: {weight:.2f}x")
    
    # Optimized parameters for better Normal ↔ R2L separation
    # Focus: deeper trees, higher learning rate, better regularization
    params = {
        'n_estimators': [800, 1000, 1200],
        'max_depth': [7, 8, 9],
        'learning_rate': [0.05, 0.08, 0.1],
        'subsample': [0.8, 0.9],
        'colsample_bytree': [0.8, 0.9],
        'gamma': [1, 1.5],
        'min_child_weight': [1, 2, 3],
        'reg_alpha': [0.5, 1.0],
        'reg_lambda': [0.8, 1.0]
    }
    
    # Create base model
    base_model = XGBClassifier(
        objective='multi:softprob',
        num_class=6,
        tree_method='hist',
        random_state=42,
        device='cpu',
        verbosity=0
    )
    
    # GridSearchCV with reduced param space for faster search
    print("\nRunning GridSearchCV (this may take 10-15 minutes)...")
    param_grid = {
        'n_estimators': [1000, 1200],
        'max_depth': [8, 9],
        'learning_rate': [0.08, 0.1],
        'subsample': [0.85, 0.9],
        'gamma': [1, 1.5]
    }
    
    grid_search = GridSearchCV(
        base_model,
        param_grid,
        cv=3,
        scoring='accuracy',
        n_jobs=-1,
        verbose=1
    )
    
    print("\n⏳ This will take time - optimizing hyperparameters...")
    grid_search.fit(X_train, y_train)
    
    print(f"\n✓ Best parameters found:")
    print(f"  {grid_search.best_params_}")
    print(f"  Best CV score: {grid_search.best_score_:.4f}")
    
    # Train final model with best params
    best_model = grid_search.best_estimator_
    
    # Train on full training data
    print("\nTraining final model on full training data...")
    best_model.fit(X_train, y_train)
    
    # Save model
    joblib.dump(best_model, MODEL_PATH)
    print(f"✓ Model saved to: {MODEL_PATH}")
    
    return best_model

# ============================================================================
# EVALUATION
# ============================================================================
def evaluate_model(model, X_test, y_test):
    """Comprehensive model evaluation"""
    
    print("\n" + "=" * 80)
    print("MODEL EVALUATION")
    print("=" * 80)
    
    # Predictions
    y_pred = model.predict(X_test)
    y_pred_proba = model.predict_proba(X_test)
    
    # Overall accuracy
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\nTest Accuracy: {accuracy:.4f} ({accuracy*100:.2f}%)")
    
    # Per-class metrics
    print(f"\n{'Attack Type':<12} {'Recall':<10} {'Precision':<10} {'F1-Score':<10} {'Support':<10}")
    print("-" * 52)
    
    precision, recall, f1, support = precision_recall_fscore_support(y_test, y_pred)
    
    for i in range(6):
        print(f"{CLASS_LABELS[i]:<12} {recall[i]:<10.4f} {precision[i]:<10.4f} {f1[i]:<10.4f} {support[i]:<10}")
    
    # Confusion matrix
    print(f"\nConfusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(cm)
    
    # Feature importance
    print(f"\nTop 10 Important Features:")
    importances = model.feature_importances_
    indices = np.argsort(importances)[-10:][::-1]
    for idx in indices:
        print(f"  {idx}: {importances[idx]:.4f}")
    
    # Focus on Normal ↔ R2L confusion
    normal_to_r2l = cm[0, 3]
    r2l_to_normal = cm[3, 0]
    print(f"\nNormal → R2L confusion: {normal_to_r2l} samples")
    print(f"R2L → Normal confusion: {r2l_to_normal} samples")
    
    return accuracy, cm

# ============================================================================
# VISUALIZATION
# ============================================================================
def visualize_results(model, X_test, y_test):
    """Create performance visualization"""
    
    print("\nGenerating visualizations...")
    
    y_pred = model.predict(X_test)
    cm = confusion_matrix(y_test, y_pred)
    
    fig, axes = plt.subplots(1, 2, figsize=(16, 6))
    
    # Confusion matrix heatmap
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=axes[0],
                xticklabels=list(CLASS_LABELS.values()),
                yticklabels=list(CLASS_LABELS.values()))
    axes[0].set_title('Confusion Matrix - Final Model', fontsize=14, fontweight='bold')
    axes[0].set_ylabel('True Label')
    axes[0].set_xlabel('Predicted Label')
    
    # Feature importance
    importances = model.feature_importances_
    indices = np.argsort(importances)[-15:]
    axes[1].barh(range(15), importances[indices])
    axes[1].set_yticks(range(15))
    axes[1].set_title('Top 15 Feature Importance', fontsize=14, fontweight='bold')
    axes[1].set_xlabel('Importance Score')
    
    plt.tight_layout()
    plt.savefig(os.path.join(BASE_DIR, 'models/final_model_performance.png'), dpi=300, bbox_inches='tight')
    print(f"✓ Visualization saved")

# ============================================================================
# MAIN
# ============================================================================
if __name__ == "__main__":
    print("=" * 80)
    print("FINAL UNSW-NB15 MODEL TRAINING PIPELINE")
    print("=" * 80)
    
    # Load data
    print("\nLoading data...")
    train_df = pd.read_csv(TRAIN_PATH)
    test_df = pd.read_csv(TEST_PATH)
    print(f"✓ Training set: {len(train_df)} samples")
    print(f"✓ Test set: {len(test_df)} samples")
    
    # Preprocess
    X_train, X_test, y_train, y_test = preprocess_dataset(train_df, test_df)
    
    # Train
    model = train_model_optimized(X_train, X_test, y_train, y_test)
    
    # Evaluate
    accuracy, cm = evaluate_model(model, X_test, y_test)
    
    # Visualize
    visualize_results(model, X_test, y_test)
    
    print("\n" + "=" * 80)
    print("✅ FINAL MODEL TRAINING COMPLETE!")
    print("=" * 80)
    print(f"\nModel saved to: {MODEL_PATH}")
    print(f"Test Accuracy: {accuracy*100:.2f}%")
    print("\nNext steps:")
    print("1. Extract centroids from correctly predicted samples")
    print("2. Update frontend preset buttons")
    print("3. Test predictions end-to-end")
