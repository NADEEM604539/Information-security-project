"""
All API endpoints for prediction, logs, and network management
Authentication handled by Clerk (frontend)
"""

from fastapi import APIRouter, Depends, HTTPException, status, Query, Header
from sqlalchemy.orm import Session
from sqlalchemy import desc
from datetime import datetime
from models import User, Network, AttackType, Log
from schemas import (
    UserCreate, UserRead,
    NetworkCreate, NetworkRead,
    AttackTypeRead,
    LogCreate, LogRead,
    PredictionInput, PredictionOutput,
    ClerkUserData
)
from db import get_db
from utils import predict_attack
from config import ADMIN_EMAILS

# Create router
router = APIRouter()


# ==================== USER MANAGEMENT ENDPOINTS ====================

@router.post("/users", response_model=UserRead, tags=["Users"])
def create_user(
    user_data: ClerkUserData,
    db: Session = Depends(get_db)
):
    """
    Create a new user or return existing user (called from frontend Clerk webhook)
    Frontend calls this after user registers/signs in with Clerk
    """
    # Check if user already exists by email
    existing_user = db.query(User).filter(User.email == user_data.email).first()
    
    if existing_user:
        # User already exists, return existing user
        print(f"User already exists: {user_data.email}, role: {existing_user.role}")
        return existing_user
    
    # Determine role based on admin email list
    role = 'admin' if user_data.email in ADMIN_EMAILS else 'user'
    
    # Create new user with appropriate role
    new_user = User(
        username=user_data.username,
        email=user_data.email,
        role=role
    )
    
    db.add(new_user)
    db.commit()
    db.refresh(new_user)
    
    print(f"New user created: {new_user.email} with ID {new_user.id}, role: {new_user.role}")
    return new_user


@router.post("/users/create", response_model=UserRead, tags=["Users"])
def create_or_get_user(
    user_data: ClerkUserData,
    db: Session = Depends(get_db)
):
    """
    Create a new user or return existing user (called from frontend API route)
    This endpoint is used by frontend /api/createuser
    Stores email in database when user signs up
    """
    try:
        # Check if user already exists by email
        existing_user = db.query(User).filter(User.email == user_data.email).first()
        
        if existing_user:
            # User already exists, return existing user
            print(f"User already exists: {user_data.email}, role: {existing_user.role}")
            return existing_user
        
        # Determine role based on admin email list
        role = 'admin' if user_data.email in ADMIN_EMAILS else 'user'
        
        # Create new user with appropriate role
        new_user = User(
            username=user_data.username,
            email=user_data.email,
            role=role
        )
        
        db.add(new_user)
        db.commit()
        db.refresh(new_user)
        
        print(f"New user created: {new_user.email} with ID {new_user.id}, role: {new_user.role}")
        return new_user
        
    except Exception as e:
        db.rollback()
        print(f"Error creating user: {str(e)}")
        raise HTTPException(status_code=500, detail=f"Failed to create user: {str(e)}")


@router.get("/users/email/{email}", response_model=UserRead, tags=["Users"])
def get_user_by_email(
    email: str,
    db: Session = Depends(get_db)
):
    """
    Get user by email (Clerk provides email to frontend, frontend queries this)
    """
    user = db.query(User).filter(User.email == email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    return user


@router.get("/users", response_model=list[UserRead], tags=["Users"])
def get_all_users(
    db: Session = Depends(get_db)
):
    """
    Get all users (Admin only - add Clerk role check in frontend)
    """
    users = db.query(User).all()
    return users


@router.get("/users/{user_id}", response_model=UserRead, tags=["Users"])
def get_user_detail(
    user_id: int,
    db: Session = Depends(get_db)
):
    """
    Get a specific user by ID
    """
    user = db.query(User).filter(User.id == user_id).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    return user


# ==================== ATTACK TYPE ENDPOINTS ====================

@router.get("/attacks", response_model=list[AttackTypeRead], tags=["Attacks"])
def get_attack_types(db: Session = Depends(get_db)):
    """
    Get all attack types (public endpoint, no auth required)
    """
    attack_types = db.query(AttackType).all()
    return attack_types


@router.get("/attacks/{attack_id}", response_model=AttackTypeRead, tags=["Attacks"])
def get_attack_type(attack_id: int, db: Session = Depends(get_db)):
    """
    Get a specific attack type
    """
    attack_type = db.query(AttackType).filter(AttackType.id == attack_id).first()
    
    if not attack_type:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attack type not found"
        )
    
    return attack_type


@router.post("/attacks", response_model=AttackTypeRead, tags=["Attacks"])
def create_attack_type(
    attack_data: dict,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Create a new attack type (admin only - requires user email header)
    """
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    name = attack_data.get('name', '').strip()
    description = attack_data.get('description', '').strip()
    
    if not name:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Attack type name is required"
        )
    
    # Check if attack type already exists
    existing = db.query(AttackType).filter(AttackType.name == name).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Attack type '{name}' already exists"
        )
    
    # Create new attack type
    new_attack = AttackType(
        name=name,
        description=description
    )
    
    db.add(new_attack)
    db.commit()
    db.refresh(new_attack)
    
    return new_attack


@router.delete("/attacks/{attack_id}", tags=["Attacks"])
def delete_attack_type(
    attack_id: int,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Delete an attack type (admin only - requires user email header)
    """
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    attack_type = db.query(AttackType).filter(AttackType.id == attack_id).first()
    
    if not attack_type:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attack type not found"
        )
    
    db.delete(attack_type)
    db.commit()
    
    return {"message": f"Attack type '{attack_type.name}' deleted successfully"}


# ==================== PREDICTION ENDPOINT ====================

@router.post("/predict", tags=["Prediction"])
def predict(
    prediction_input: PredictionInput,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Predict attack type from network traffic features
    Frontend should pass user email in header
    """

    # ---------------------------------------------------
    # Logging
    # ---------------------------------------------------
    import logging
    from datetime import datetime

    logger = logging.getLogger(__name__)
    logger.info("Prediction request received")
    logger.info(f"  src_ip: {prediction_input.src_ip}")
    logger.info(f"  dst_ip: {prediction_input.dst_ip}")
    logger.info(f"  protocol: {prediction_input.protocol}")
    logger.info(f"  duration: {prediction_input.duration}")
    logger.info(f"  src_bytes: {prediction_input.src_bytes}")
    logger.info(f"  dst_bytes: {prediction_input.dst_bytes}")

    # ---------------------------------------------------
    # Validate user email header
    # ---------------------------------------------------
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )

    user = db.query(User).filter(User.email == user_email).first()

    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # ---------------------------------------------------
    # Validate network ownership (if provided)
    # ---------------------------------------------------
    if prediction_input.network_id is not None:
        network = db.query(Network).filter(
            Network.id == prediction_input.network_id,
            Network.user_id == user.id
        ).first()

        if not network:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Network not found or unauthorized"
            )

    # ---------------------------------------------------
    # ML Prediction
    # ---------------------------------------------------
    try:
        result = predict_attack(prediction_input.features)

        attack_type = result["attack_type"]
        confidence = result["confidence"]
        scores = result["scores"]

    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Prediction failed: {str(e)}"
        )

    # ---------------------------------------------------
    # Fetch attack type from database
    # ---------------------------------------------------
    attack_record = db.query(AttackType).filter(
        AttackType.name == attack_type
    ).first()

    if not attack_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Attack type '{attack_type}' not found in database"
        )

    # ---------------------------------------------------
    # Store log (only if network_id exists)
    # ---------------------------------------------------
    if prediction_input.network_id is not None:
        logger.info("Creating log entry")

        try:
            log_entry = Log(
                user_id=user.id,
                network_id=prediction_input.network_id,
                attack_id=attack_record.id,
                confidence=confidence,
                raw_data=prediction_input.raw_data,
                src_ip=prediction_input.src_ip,
                dst_ip=prediction_input.dst_ip,
                protocol=prediction_input.protocol,
                duration=prediction_input.duration,
                src_bytes=prediction_input.src_bytes,
                dst_bytes=prediction_input.dst_bytes
            )

            db.add(log_entry)
            db.commit()
            db.refresh(log_entry)
            timestamp = log_entry.timestamp

        except Exception as e:
            logger.error(f"Failed to save log: {e}")
            db.rollback()
            timestamp = datetime.now()

    else:
        logger.info("Skipping database logging (no network_id)")
        timestamp = datetime.now()

    # ---------------------------------------------------
    # API Response
    # ---------------------------------------------------
    return {
        "prediction": attack_type,
        "attack_type": attack_type,
        "attack_type_id": attack_record.id,
        "confidence": confidence,
        "scores": scores,
        "timestamp": timestamp
    }


# ==================== LOG ENDPOINTS ====================

@router.post("/logs", response_model=LogRead, tags=["Logs"])
def create_log(
    log_data: LogCreate,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Create a new log entry (manual entry)
    Frontend should pass user email in header
    """
    # Get user from email
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Verify network belongs to user (if network_id is provided)
    if log_data.network_id:
        network = db.query(Network).filter(
            Network.id == log_data.network_id,
            Network.user_id == user.id
        ).first()
        
        if not network:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Network not found or unauthorized"
            )
    
    # Verify attack type exists
    attack_type = db.query(AttackType).filter(
        AttackType.id == log_data.attack_id
    ).first()
    
    if not attack_type:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attack type not found"
        )
    
    # Create log entry
    new_log = Log(
        user_id=user.id,
        network_id=log_data.network_id,
        attack_id=log_data.attack_id,
        src_ip=log_data.src_ip,
        dst_ip=log_data.dst_ip,
        protocol=log_data.protocol,
        duration=log_data.duration,
        src_bytes=log_data.src_bytes,
        dst_bytes=log_data.dst_bytes,
        confidence=log_data.confidence,
        raw_data=log_data.raw_data
    )
    
    db.add(new_log)
    db.commit()
    db.refresh(new_log)
    
    return new_log


@router.get("/logs", response_model=list[LogRead], tags=["Logs"])
def get_user_logs(
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100)
):
    """
    Get logs for the current user
    Frontend should pass user email in header
    """
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    # Get user from email
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    logs = db.query(Log).filter(
        Log.user_id == user.id
    ).order_by(desc(Log.timestamp)).offset(skip).limit(limit).all()
    
    return logs


@router.get("/logs/all", response_model=list[LogRead], tags=["Logs"])
def get_all_logs(
    db: Session = Depends(get_db),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100)
):
    """
    Get all logs (Admin only - verify in frontend)
    """
    logs = db.query(Log).order_by(desc(Log.timestamp)).offset(skip).limit(limit).all()
    return logs


@router.get("/logs/{log_id}", response_model=LogRead, tags=["Logs"])
def get_log_detail(
    log_id: int,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Get a specific log entry
    """
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    log = db.query(Log).filter(Log.id == log_id).first()
    
    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Log not found"
        )
    
    # Get user
    user = db.query(User).filter(User.email == user_email).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Check authorization
    if user.role != "admin" and log.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unauthorized to view this log"
        )
    
    return log


# ==================== NETWORK ENDPOINTS ====================

@router.post("/networks", response_model=NetworkRead, tags=["Networks"])
def create_network(
    network_data: NetworkCreate,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Create a new network for the user
    Frontend should pass user email in header
    """
    # Get user from email
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    new_network = Network(
        user_id=user.id,
        network_name=network_data.network_name,
        ip_range=network_data.ip_range
    )
    
    db.add(new_network)
    db.commit()
    db.refresh(new_network)
    
    return new_network


@router.get("/networks", response_model=list[NetworkRead], tags=["Networks"])
def get_user_networks(
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Get networks for the current user
    Frontend should pass user email in header
    """
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    # Get user from email
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    networks = db.query(Network).filter(
        Network.user_id == user.id
    ).all()
    
    return networks


# ==================== ADMIN NETWORKS ENDPOINT ====================

@router.get("/networks/admin", response_model=list[NetworkRead], tags=["Networks"])
def get_all_networks_admin(
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Get all networks (admin only)
    Admin endpoint for system-wide network management
    """
    # Get user from email
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    # Check if user is admin
    if user.role != 'admin':
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only admins can view all networks"
        )
    
    networks = db.query(Network).all()
    
    return networks


# ==================== NETWORK DETAIL ENDPOINT ====================

@router.get("/networks/{network_id}", response_model=NetworkRead, tags=["Networks"])
def get_network_detail(
    network_id: int,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Get a specific network
    """
    # Get user from email
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    network = db.query(Network).filter(
        Network.id == network_id,
        Network.user_id == user.id
    ).first()
    
    if not network:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found or unauthorized"
        )
    
    return network


@router.delete("/networks/{network_id}", tags=["Networks"])
def delete_network(
    network_id: int,
    user_email: str = Header(None, alias="user-email"),
    db: Session = Depends(get_db)
):
    """
    Delete a network
    """
    # Get user from email
    if not user_email:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="User email header is required"
        )
    
    user = db.query(User).filter(User.email == user_email).first()
    
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )
    
    network = db.query(Network).filter(
        Network.id == network_id,
        Network.user_id == user.id
    ).first()
    
    if not network:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Network not found or unauthorized"
        )
    
    db.delete(network)
    db.commit()
    
    return {"detail": "Network deleted successfully"}




