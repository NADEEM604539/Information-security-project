"""
Pydantic schemas for request/response validation
"""

from pydantic import BaseModel, EmailStr
from datetime import datetime
from typing import Optional, List, Dict, Any


# ==================== User Schemas ====================
class UserCreate(BaseModel):
    """Schema for creating a user (email comes from Clerk)"""
    username: str
    email: EmailStr
    role: str = "user"


class UserRead(BaseModel):
    """Schema for user response"""
    id: int
    username: str
    email: str
    role: str
    created_at: datetime

    class Config:
        from_attributes = True


# ==================== Network Schemas ====================
class NetworkCreate(BaseModel):
    """Schema for creating a network"""
    network_name: str
    ip_range: Optional[str] = None


class NetworkRead(BaseModel):
    """Schema for network response"""
    id: int
    user_id: int
    network_name: str
    ip_range: Optional[str]
    created_at: datetime

    class Config:
        from_attributes = True


# ==================== Attack Type Schemas ====================
class AttackTypeRead(BaseModel):
    """Schema for attack type response"""
    id: int
    name: str
    description: Optional[str]

    class Config:
        from_attributes = True


# ==================== Log Schemas ====================
class LogCreate(BaseModel):
    """Schema for creating a log"""
    network_id: Optional[int] = None
    attack_id: int
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    protocol: Optional[str] = None
    duration: Optional[float] = None
    src_bytes: Optional[int] = None
    dst_bytes: Optional[int] = None
    confidence: float
    raw_data: Optional[Dict[str, Any]] = None


class LogRead(BaseModel):
    """Schema for log response"""
    id: int
    user_id: int
    attack_id: int
    network_id: Optional[int]
    timestamp: datetime
    src_ip: Optional[str]
    dst_ip: Optional[str]
    protocol: Optional[str]
    duration: Optional[float]
    src_bytes: Optional[int]
    dst_bytes: Optional[int]
    confidence: float
    raw_data: Optional[Dict[str, Any]]
    attack_type: AttackTypeRead
    network: Optional[NetworkRead] = None

    class Config:
        from_attributes = True


# ==================== Prediction Schemas ====================
class PredictionInput(BaseModel):
    """Schema for prediction request"""
    features: List[float]  # ML model features
    network_id: Optional[int] = None  # Network ID (optional for testing)
    raw_data: Optional[Dict[str, Any]] = None
    src_ip: Optional[str] = None  # Source IP address
    dst_ip: Optional[str] = None  # Destination IP address
    protocol: Optional[str] = None  # Protocol type (TCP/UDP/ICMP)
    duration: Optional[float] = None  # Connection duration
    src_bytes: Optional[int] = None  # Bytes from source
    dst_bytes: Optional[int] = None  # Bytes to destination


class PredictionOutput(BaseModel):
    """Schema for prediction response"""
    prediction: str  # Attack type name
    confidence: float
    attack_type: str  # Specific attack type (Normal, Probe, DoS, R2L, U2R, Botnet, or Attack)
    scores: Optional[Dict[str, int]] = None  # Classification scores for all attack types
    attack_type_id: int
    timestamp: datetime


# ==================== Authentication Schemas ====================
class ClerkUserData(BaseModel):
    """Schema for Clerk user data from frontend"""
    email: EmailStr
    username: str
    role: str = "user"
