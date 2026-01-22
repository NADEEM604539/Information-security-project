"""
SQLAlchemy ORM models
"""

from sqlalchemy import Column, Integer, String, DateTime, Float, JSON, ForeignKey, Boolean
from sqlalchemy.orm import relationship
from datetime import datetime
from db import Base


class User(Base):
    """User model for storing user information (auth handled by Clerk)"""
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(50), unique=True, nullable=False, index=True)
    email = Column(String(100), unique=True, nullable=False, index=True)
    role = Column(String(50), default="user", nullable=False)  # "user" or "admin"
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    networks = relationship("Network", back_populates="user", cascade="all, delete-orphan")
    logs = relationship("Log", back_populates="user", cascade="all, delete-orphan")


class Network(Base):
    """Network model for storing network information"""
    __tablename__ = "networks"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    network_name = Column(String(100))
    ip_range = Column(String(50))
    created_at = Column(DateTime, default=datetime.utcnow, nullable=False)

    # Relationships
    user = relationship("User", back_populates="networks")
    logs = relationship("Log", back_populates="network", cascade="all, delete-orphan")


class AttackType(Base):
    """Attack type model for classifying network attacks"""
    __tablename__ = "attack_types"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False, index=True)
    description = Column(String(500))

    # Relationships
    logs = relationship("Log", back_populates="attack_type", cascade="all, delete-orphan")


class Log(Base):
    """Log model for storing prediction results"""
    __tablename__ = "logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    attack_id = Column(Integer, ForeignKey("attack_types.id"), nullable=False, index=True)
    network_id = Column(Integer, ForeignKey("networks.id"))
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    src_ip = Column(String(50))
    dst_ip = Column(String(50))
    protocol = Column(String(20))
    duration = Column(Float)
    src_bytes = Column(Integer)
    dst_bytes = Column(Integer)
    confidence = Column(Float)
    raw_data = Column(JSON)

    # Relationships
    user = relationship("User", back_populates="logs")
    network = relationship("Network", back_populates="logs")
    attack_type = relationship("AttackType", back_populates="logs")
