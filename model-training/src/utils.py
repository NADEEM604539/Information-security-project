import pandas as pd
import joblib

def load_dataset(train_path, test_path):
    """
    Load training and test datasets as pandas DataFrames.
    """
    train_df = pd.read_csv(train_path, header=None)
    test_df = pd.read_csv(test_path, header=None)
    return train_df, test_df

def save_model(model, model_path):
    """
    Save trained ML model or pipeline to a file.
    """
    joblib.dump(model, model_path)
    print(f"Saved model/pipeline at: {model_path}")

def load_model(model_path):
    """
    Load a saved ML model or pipeline from a file.
    """
    return joblib.load(model_path)
