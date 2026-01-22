"""
Utility functions for ML model loading and prediction
Uses UNSW-NB15 trained XGBoost model for 6-class attack detection
"""

import joblib
import os
import numpy as np
import pandas as pd
from typing import Dict
from fastapi import HTTPException, status
from config import MODEL_PATH, SCALER_PATH, FEATURE_COLUMNS_PATH

# ==================== Global Model Variables ====================
_model = None
_scaler = None
_feature_columns = None
_categorical_encoders = None

# Class mapping for UNSW-NB15 model
CLASS_MAPPING = {
    0: 'Normal',
    1: 'DoS',
    2: 'Probe',
    3: 'R2L',
    4: 'U2R',
    5: 'Botnet'
}


def load_model():
    """Load XGBoost model from pickle file"""
    global _model
    if _model is None:
        try:
            model_path = os.path.join(os.path.dirname(__file__), MODEL_PATH)
            if not os.path.exists(model_path):
                raise FileNotFoundError(f"Model file not found at {model_path}")
            
            _model = joblib.load(model_path)
            print(f"[OK] Model loaded from: {model_path}")
        except Exception as e:
            print(f"[ERROR] Error loading model: {e}")
            raise
    
    return _model


def load_scaler():
    """Load feature scaler from pickle file"""
    global _scaler
    if _scaler is None:
        try:
            scaler_path = os.path.join(os.path.dirname(__file__), SCALER_PATH)
            if not os.path.exists(scaler_path):
                raise FileNotFoundError(f"Scaler file not found at {scaler_path}")
            
            _scaler = joblib.load(scaler_path)
            print(f"[OK] Scaler loaded from: {scaler_path}")
        except Exception as e:
            print(f"[ERROR] Error loading scaler: {e}")
            raise
    
    return _scaler


def load_feature_columns():
    """Load feature column names from pickle file"""
    global _feature_columns
    if _feature_columns is None:
        try:
            columns_path = os.path.join(os.path.dirname(__file__), FEATURE_COLUMNS_PATH)
            if not os.path.exists(columns_path):
                raise FileNotFoundError(f"Feature columns file not found at {columns_path}")
            
            _feature_columns = joblib.load(columns_path)
            print(f"[OK] Feature columns loaded from: {columns_path}")
        except Exception as e:
            print(f"[ERROR] Error loading feature columns: {e}")
            raise
    
    return _feature_columns


def load_categorical_encoders():
    """Load categorical encoders for proto, service, state"""
    global _categorical_encoders
    if _categorical_encoders is None:
        try:
            # Adjust path relative to backend directory
            backend_dir = os.path.dirname(__file__)
            encoders_path = os.path.join(backend_dir, '../model-training/models/unswnb15_categorical_encoders.pkl')
            
            if not os.path.exists(encoders_path):
                print(f"⚠ Categorical encoders not found at {encoders_path}")
                _categorical_encoders = {}
            else:
                _categorical_encoders = joblib.load(encoders_path)
                print(f"✓ Categorical encoders loaded from: {encoders_path}")
        except Exception as e:
            print(f"⚠ Error loading categorical encoders: {e}")
            _categorical_encoders = {}
    
    return _categorical_encoders


def get_model():
    """Get loaded ML model (lazy loading)"""
    try:
        return load_model()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to load ML model: {str(e)}",
        )


def preprocess_features(features: list) -> np.ndarray:
    """
    Preprocess network traffic features for model prediction
    
    Args:
        features: List of 41 numeric features (39 numeric + 2 padding zeros)
                 Features are RAW VALUES that need to be scaled
    
    Returns:
        Numpy array ready for model.predict() (scaled)
    
    Raises:
        ValueError: If features != 41 or contain NaN/Inf values
    """
    try:
        # Validate input - expect 41 features (39 numeric + 2 padding)
        if len(features) != 41:
            raise ValueError(f"Expected 41 features (39 numeric + 2 padding), got {len(features)}")
        
        # Convert to numpy array
        X = np.array(features, dtype=np.float64).reshape(1, -1)
        
        # Check for NaN/Inf values
        if np.any(np.isnan(X)):
            raise ValueError("Features contain NaN values")
        if np.any(np.isinf(X)):
            raise ValueError("Features contain infinite values")
        
        # CRITICAL FIX: Scale features using the StandardScaler from training
        # Frontend sends raw, unscaled values - we must scale them here
        scaler = load_scaler()
        
        # Get feature columns to create properly named DataFrame
        feature_columns = load_feature_columns()
        
        # Create DataFrame with proper column names for scaler
        X_df = pd.DataFrame(X, columns=feature_columns)
        
        # Scale the features
        X_scaled = scaler.transform(X_df)
        
        return X_scaled[0]
        
    except ValueError as e:
        raise
    except Exception as e:
        print(f"Preprocessing error: {e}")
        raise


def preprocess_raw_features(proto: str, service: str, state: str, numeric_features: dict) -> np.ndarray:
    """
    Preprocess raw network features into 41 scaled features for model prediction
    
    This handles categorical encoding and feature scaling for raw network data
    
    Args:
        proto: Protocol string ('tcp', 'udp', 'icmp', etc.)
        service: Service string ('-', 'http', 'dns', etc.) 
        state: Connection state ('INT', 'CON', 'FIN', etc.)
        numeric_features: Dict with numeric feature values (dur, spkts, dpkts, etc.)
    
    Returns:
        Numpy array of 41 scaled features ready for model prediction
    
    Raises:
        ValueError: If feature counts or values are invalid
    """
    try:
        # Load encoders
        encoders = load_categorical_encoders()
        scaler = load_scaler()
        
        # Feature list in training order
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
        
        # Build feature vector
        features_dict = {
            'proto': proto,
            'service': service,
            'state': state,
            **numeric_features
        }
        
        # Encode categorical features
        X = []
        for feature_name in SELECTED_FEATURES:
            if feature_name == 'proto':
                if 'proto' in encoders and encoders['proto']:
                    try:
                        val = encoders['proto'].transform([proto.lower().strip()])[0]
                    except:
                        val = 0
                else:
                    val = 0
            elif feature_name == 'service':
                if 'service' in encoders and encoders['service']:
                    try:
                        val = encoders['service'].transform([service.lower().strip()])[0]
                    except:
                        val = 0
                else:
                    val = 0
            elif feature_name == 'state':
                if 'state' in encoders and encoders['state']:
                    try:
                        val = encoders['state'].transform([state.lower().strip()])[0]
                    except:
                        val = 0
                else:
                    val = 0
            else:
                # Numeric feature
                val = numeric_features.get(feature_name, 0)
            
            X.append(float(val) if val is not None else 0.0)
        
        # Create DataFrame for scaling
        X_df = pd.DataFrame([X], columns=SELECTED_FEATURES)
        
        # Add padding to reach 41 features
        X_df['is_sm_ips_ports'] = X_df.get('is_sm_ips_ports', 0)
        X_df['padding_0'] = 0
        X_df['padding_1'] = 0
        
        # Ensure exact column order and count
        expected_cols = ['dur', 'spkts', 'dpkts', 'sbytes', 'dbytes', 'rate', 'sttl', 'dttl', 
                         'sload', 'dload', 'sloss', 'dloss', 'sinpkt', 'dinpkt', 'sjit', 'djit', 
                         'swin', 'stcpb', 'dtcpb', 'dwin', 'tcprtt', 'synack', 'ackdat', 'smean', 
                         'dmean', 'trans_depth', 'response_body_len', 'ct_srv_src', 'ct_state_ttl', 
                         'ct_dst_ltm', 'ct_src_dport_ltm', 'ct_dst_sport_ltm', 'ct_dst_src_ltm', 
                         'is_ftp_login', 'ct_ftp_cmd', 'ct_flw_http_mthd', 'ct_src_ltm', 'ct_srv_dst',
                         'is_sm_ips_ports', 'padding_0', 'padding_1']
        
        # Reorder columns to match training data
        X_reordered = pd.DataFrame(index=X_df.index)
        for col in expected_cols:
            X_reordered[col] = X_df.get(col, 0)
        
        # Scale using training scaler
        X_scaled = scaler.transform(X_reordered)
        
        return X_scaled[0]  # Return as 1D array
        
    except Exception as e:
        print(f"Raw feature preprocessing error: {e}")
        raise ValueError(f"Failed to preprocess raw features: {str(e)}")


def predict_attack(features: list) -> Dict:
    """
    Make a multi-class prediction using UNSW-NB15 XGBoost model
    
    Args:
        features: List of 41 numeric features (39 scaled numeric + 2 padding zeros)
    
    Returns:
        Dict with:
        - prediction: Attack type name
        - attack_type: Same as prediction (for compatibility)
        - confidence: Maximum probability score (0-1)
        - scores: Dictionary with probability for each class
    
    Raises:
        Exception: If prediction fails
    """
    try:
        # Validate input
        if not isinstance(features, (list, np.ndarray)):
            raise TypeError("Features must be a list or numpy array")
        
        if len(features) != 41:
            raise ValueError(f"Expected 41 features (39 numeric + 2 padding), got {len(features)}")
        
        # Load model
        model = get_model()
        
        # Preprocess features (validate and reshape)
        processed_features = preprocess_features(features)
        
        # Make prediction
        prediction_class = model.predict([processed_features])[0]
        
        # Get probabilities
        probabilities = model.predict_proba([processed_features])[0]
        
        # FIX: Handle Normal ↔ R2L decision boundary overlap
        # If model predicts R2L but Normal probability is higher, predict Normal instead
        # This resolves the issue where Normal samples fall in the R2L decision region
        if prediction_class == 3 and probabilities[0] > probabilities[3]:  # 0=Normal, 3=R2L
            prediction_class = 0
        
        # Map class index to attack type name
        attack_type = CLASS_MAPPING.get(int(prediction_class), 'Unknown')
        
        # Get confidence (max probability)
        confidence = float(max(probabilities))
        
        # Build scores dictionary
        scores = {
            CLASS_MAPPING[i]: float(probabilities[i])
            for i in range(len(CLASS_MAPPING))
        }
        
        print(f"[OK] Prediction: {attack_type}, Confidence: {confidence:.4f}")
        
        return {
            'prediction': attack_type,
            'attack_type': attack_type,
            'confidence': confidence,
            'scores': scores
        }
    
    except ValueError as e:
        print(f"Validation error: {e}")
        raise
    except Exception as e:
        print(f"Prediction error: {str(e)}")
        import traceback
        traceback.print_exc()
        raise Exception(f"Prediction failed: {str(e)}")
