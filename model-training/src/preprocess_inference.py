"""
Preprocessing utilities for UNSW-NB15 model predictions
Ensures consistent scaling and feature ordering for inference
"""

import numpy as np
import pandas as pd
import joblib
import os

# Get paths
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCALER_PATH = os.path.join(BASE_DIR, "models/unswnb15_scaler.pkl")
FEATURE_COLUMNS_PATH = os.path.join(BASE_DIR, "models/unswnb15_feature_columns.pkl")

class PreprocessingPipeline:
    """
    Consistent preprocessing pipeline for UNSW-NB15 model inference
    Ensures features are scaled identically to training
    """
    
    def __init__(self):
        """Initialize with saved scaler and feature columns"""
        try:
            self.scaler = joblib.load(SCALER_PATH)
            self.feature_columns = joblib.load(FEATURE_COLUMNS_PATH)
        except FileNotFoundError:
            print("⚠️  Warning: Scaler or feature columns not found.")
            print("   Make sure to run train_unswnb15_multiclass.py first")
            self.scaler = None
            self.feature_columns = None
    
    def preprocess_features(self, features):
        """
        Preprocess a 41-feature vector for model inference
        
        Args:
            features: List or array of 41 numeric features
            
        Returns:
            Scaled features ready for model prediction
        """
        if len(features) != 41:
            raise ValueError(f"Expected 41 features, got {len(features)}")
        
        # Convert to dataframe for scaling consistency
        X = pd.DataFrame([features], columns=self.feature_columns)
        
        # Fill NaN values
        X = X.fillna(0)
        
        # Scale using training scaler
        if self.scaler is not None:
            X_scaled = self.scaler.transform(X)
        else:
            X_scaled = X.values
        
        return X_scaled[0]  # Return 1D array
    
    def validate_features(self, features):
        """
        Validate that features are in correct format
        
        Args:
            features: List of features
            
        Returns:
            True if valid, raises exception if not
        """
        if not isinstance(features, (list, np.ndarray)):
            raise TypeError("Features must be a list or numpy array")
        
        if len(features) != 41:
            raise ValueError(f"Expected 41 features, got {len(features)}")
        
        # Check all numeric
        try:
            features = [float(f) for f in features]
        except (ValueError, TypeError):
            raise TypeError("All features must be numeric values")
        
        return True


# Global pipeline instance
_pipeline = None

def get_pipeline():
    """Get or initialize the global preprocessing pipeline"""
    global _pipeline
    if _pipeline is None:
        _pipeline = PreprocessingPipeline()
    return _pipeline

def preprocess_inference_input(features):
    """
    Preprocess features for model inference
    This is the main function called by the API
    
    Args:
        features: 41-element list or array of numeric features
        
    Returns:
        Scaled numpy array ready for model.predict()
    """
    pipeline = get_pipeline()
    pipeline.validate_features(features)
    return pipeline.preprocess_features(features)

