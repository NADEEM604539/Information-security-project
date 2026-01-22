"""
Configuration file for FastAPI backend
"""

# Database Configuration
DB_URL = "mysql+pymysql://root:NdM604539@localhost:3306/idps_db"

# # JWT Configuration
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

# ML Model Paths (UNSW-NB15 Multi-class Model)
MODEL_PATH = "../model-training/models/xgb_unswnb15_final_model.pkl"
SCALER_PATH = "../model-training/models/unswnb15_final_scaler.pkl"
FEATURE_COLUMNS_PATH = "../model-training/models/unswnb15_final_feature_columns.pkl"

# Application Settings
DEBUG = True
APP_NAME = "IDPS Backend"
API_VERSION = "1.0.0"

# Admin Emails (list of emails that should have admin role)
ADMIN_EMAILS = [
    "ndm604539@gmail.com",
]
