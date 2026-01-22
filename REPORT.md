## System Overview

Your IDPS (Intrusion Detection and Prevention System) has 3 layers:

1. **Frontend** (Next.js) - User Interface
2. **Backend** (FastAPI) - API & Business Logic
3. **ML Model** (XGBoost) - Attack Classification

---

## 1. FRONTEND LAYER

### Technology
- **Framework**: Next.js 14
- **Auth**: Clerk (handles sign-in/sign-up)
- **Styling**: CSS/Tailwind

### Routes

#### Public Routes (No Auth Required)
- `/` - Home page
- `/about` - About page
- `/sign-in` - Clerk sign-in modal
- `/sign-up` - Clerk sign-up modal

#### Admin Routes (ADMIN role only)
- `/admin/dashboard` - Main admin dashboard
- `/admin/users` - Manage users
- `/admin/attack-types` - Attack type management
- `/admin/logs` - System logs
- `/admin/networks` - Network management

#### User Routes (USER role only)
- `/user/dashboard` - User dashboard
- `/user/logs` - User's prediction logs
- `/user/networks` - User's networks
- `/user/predict` - Make predictions




## 🔐 Middleware Changes Made
### After (2 Roles)
```javascript
const isAdminRoute = createRouteMatcher(['/admin(.*)'])
const isUserRoute = createRouteMatcher(['/user(.*)'])
// librarian routes removed
```

### How It Works
```
User tries to access /admin/dashboard
      ↓
Check: Is user ADMIN role?
      ↓
YES → Allow access
NO → Redirect to /user/dashboard
```

---


## Middleware Logic

### Public Routes (No Authentication)
- `/sign-in`
- `/sign-up`
- `/api/createuser`
- `/about`

### Protected Routes

#### Admin Routes (`/admin/*`)
- **Allowed role**: ADMIN
- **If user role is not ADMIN**: Redirected to `/user/dashboard`

#### User Routes (`/user/*`)
- **Allowed role**: USER
- **If user role is not USER**: Redirected to `/admin/dashboard`

## How It Works

1. User tries to access `/admin/dashboard`
2. Middleware checks:
   - Is user authenticated? (Clerk session)
   - Does user have ADMIN role?
3. If role is USER → Redirect to `/user/dashboard`
4. If role is ADMIN → Allow access
5. If no role in cookie → Fetch from backend via API

## Backend API Endpoint Used

```
GET /api/users/email/{email}
```

Returns:
```json
{
  "id": 1,
  "username": "john_doe",
  "email": "john@example.com",
  "role": "admin",
  "created_at": "2024-12-22T10:00:00"
}
```



## 6. Database Schema (Visual)

```
┌──────────────────────────────────────────────────────────┐
│ users                                                    │
├──────────────────────────────────────────────────────────┤
│ id (PRIMARY KEY)                                         │
│ username (UNIQUE)  → 'john_doe'                          │
│ email (UNIQUE)     → 'john@example.com'                  │
│ role               → 'admin' OR 'user'                   │
│ created_at         → 2024-12-22T10:00:00                 │
└──────────────────┬───────────────────────────────────────┘
                   │ (1 user has many networks)
                   │ (1 user has many logs)
                   │
       ┌───────────┴───────────┐
       │                       │
       ▼                       ▼
┌──────────────────────┐  ┌──────────────────────────┐
│ networks             │  │ logs                     │
├──────────────────────┤  ├──────────────────────────┤
│ id                   │  │ id                       │
│ user_id (FK)         │  │ user_id (FK)             │
│ network_name         │  │ network_id (FK)          │
│ ip_range             │  │ attack_id (FK) ──────────┐
│ created_at           │  │ confidence    → 0.95     │
└──────────────────────┘  │ src_ip → 192.168.1.100   │
                          │ dst_ip → 10.0.0.1        │
                          │ protocol → 'tcp'         │
                          │ duration → 25.5          │
                          │ src_bytes → 1024         │
                          │ dst_bytes → 2048         │
                          │ timestamp                │
                          │ raw_data (JSON)          │
                          └──────────────┬───────────┘
                                         │ (1 attack_type has many logs)
                                         │
                                         ▼
                          ┌──────────────────────────┐
                          │ attack_types             │
                          ├──────────────────────────┤
                          │ id                       │
                          │ name (UNIQUE)            │
                          │   → 'Normal'             │
                          │   → 'DoS'                │
                          │   → 'Probe'              │
                          │   → 'R2L'                │
                          │   → 'U2R'                │
                          │   → 'Botnet'             │
                          │ description              │
                          └──────────────────────────┘
```


**41 Features Meaning:**
| Feature | Meaning |
|---------|---------|
| dur | Connection duration (seconds) |
| spkts | Source packets |
| dpkts | Destination packets |
| sbytes | Source bytes |
| dbytes | Destination bytes |
| rate | Packet rate |
| sttl | Source TTL (Time To Live) |
| dttl | Destination TTL |
| sload | Source load |
| dload | Destination load |
| sloss | Source packet loss |
| dloss | Destination packet loss |
| sinpkt | Source inter-packet time |
| dinpkt | Destination inter-packet time |
| sjit | Source jitter |
| djit | Destination jitter |
| swin | Source window size |
| stcpb | Source TCP base sequence number |
| dtcpb | Destination TCP base sequence number |
| dwin | Destination window size |
| tcprtt | TCP round trip time |
| synack | SYN-ACK time |
| ackdat | ACK data time |
| smean | Source packet size mean |
| dmean | Destination packet size mean |
| trans_depth | Applet transaction depth |
| response_body_len | HTTP response body length |
| ct_srv_src | Count of connections to server from source |
| ct_state_ttl | Count of connections with same TTL |
| ct_dst_ltm | Count of connections to destination in last time interval |
| ct_src_dport_ltm | Count of source-destination port pairs |
| ct_dst_sport_ltm | Count of destination sport pairs |
| ct_dst_src_ltm | Count of dst-src pairs |
| is_ftp_login | FTP login flag |
| ct_ftp_cmd | Count of FTP commands |
| ct_flw_http_mthd | Count of HTTP methods |
| ct_src_ltm | Count of source connections in time |
| ct_srv_dst | Count of connections to server destination |
| is_sm_ips_ports | Same IP and port flag |





## 📊 API Endpoint Summary

| Method | Endpoint | Purpose |
|--------|----------|---------|
| POST | `/api/users/create` | Create/get user |
| GET | `/api/users/email/{email}` | Get user by email |
| **POST** | **`/api/predict`** | **Make prediction** ⭐ |
| GET | `/api/logs` | Get prediction history |
| POST | `/api/networks` | Create network |
| GET | `/api/networks/{user_id}` | Get user's networks |

---

## 🛠️ How to Use the Predict Endpoint

### Example Request:
```bash
curl -X POST http://localhost:8000/api/predict \
  -H "Content-Type: application/json" \
  -H "user-email: user@example.com" \
  -d '{
    "features": [25.5, 100, 50, 1024, 2048, 50, 64, 64, 100, 200, 0, 0, 0.5, 0.3, 0.1, 0.2, 65535, 1000, 2000, 65535, 0.05, 0.02, 0.03, 512, 512, 1, 0, 5, 10, 8, 12, 15, 20, 0, 0, 0, 3, 5, 0, 0, 0],
    "src_ip": "192.168.1.100",
    "dst_ip": "10.0.0.1",
    "protocol": "tcp",
    "duration": 25.5,
    "src_bytes": 1024,
    "dst_bytes": 2048,
    "network_id": 5
  }'
```

### Expected Response:
```json
{
  "prediction": "DoS",
  "attack_type": "DoS",
  "attack_type_id": 2,
  "confidence": 0.95,
  "scores": {
    "Normal": 0.02,
    "DoS": 0.95,
    "Probe": 0.01,
    "R2L": 0.01,
    "U2R": 0.005,
    "Botnet": 0.005
  },
  "timestamp": "2024-12-22T10:30:45.123456"
}
```

---

## 🚀 What Happens Behind the Scenes

### 1. Validation (api.py, lines 258-310)
```python
# Check user exists
user = db.query(User).filter(User.email == user_email).first()

# Check network belongs to user
network = db.query(Network).filter(
    Network.id == network_id,
    Network.user_id == user.id
).first()
```

### 2. Model Prediction (utils.py, line 280)
```python
def predict_attack(features):
    # Validate 41 features
    # Load scaler
    # Scale features: (x - mean) / std
    # Load model
    # Make prediction
    # Get probabilities
    # Return result
```

### 3. Database Save (api.py, lines 350-380)
```python
log_entry = Log(
    user_id=user.id,
    network_id=network.id,
    attack_id=attack_record.id,
    confidence=confidence,
    src_ip=prediction_input.src_ip,
    ...
)
db.add(log_entry)
db.commit()
```

---

## 📈 Attack Types (6 Classes)

| Class | Name | What It Is |
|-------|------|-----------|
| 0 | **Normal** | Legitimate traffic |
| 1 | **DoS** | Flooding/overwhelming service |
| 2 | **Probe** | Network scanning for vulnerabilities |
| 3 | **R2L** | Remote login attempt |
| 4 | **U2R** | Privilege escalation |
| 5 | **Botnet** | Compromised bot controlled remotely |

---



### Users Table
```sql
CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username VARCHAR(50) UNIQUE NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    role VARCHAR(50),  -- 'user' or 'admin'
    created_at DATETIME DEFAULT NOW()
);
```

### Networks Table
```sql
CREATE TABLE networks (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    network_name VARCHAR(100),
    ip_range VARCHAR(50),
    created_at DATETIME DEFAULT NOW(),
    FOREIGN KEY (user_id) REFERENCES users(id)
);
```

### AttackTypes Table
```sql
CREATE TABLE attack_types (
    id INTEGER PRIMARY KEY,
    name VARCHAR(100) UNIQUE NOT NULL,  -- 'Normal', 'DoS', 'Probe', 'R2L', 'U2R', 'Botnet'
    description VARCHAR(500)
);
```

### Logs Table
```sql
CREATE TABLE logs (
    id INTEGER PRIMARY KEY,
    user_id INTEGER NOT NULL,
    attack_id INTEGER NOT NULL,
    network_id INTEGER,
    timestamp DATETIME DEFAULT NOW(),
    src_ip VARCHAR(50),
    dst_ip VARCHAR(50),
    protocol VARCHAR(20),
    duration FLOAT,
    src_bytes INTEGER,
    dst_bytes INTEGER,
    confidence FLOAT,
    raw_data JSON,
    FOREIGN KEY (user_id) REFERENCES users(id),
    FOREIGN KEY (attack_id) REFERENCES attack_types(id),
    FOREIGN KEY (network_id) REFERENCES networks(id)
);
```

---