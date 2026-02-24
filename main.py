import os
import uuid
import hashlib
import requests
from datetime import datetime, timedelta

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from jose import jwt, JWTError

# ================= CONFIG =================

SECRET_KEY = os.getenv("SECRET_KEY")
ALGORITHM = "HS256"

REDIS_URL = os.getenv("UPSTASH_REDIS_REST_URL")
REDIS_TOKEN = os.getenv("UPSTASH_REDIS_REST_TOKEN")

if not SECRET_KEY:
    raise Exception("SECRET_KEY not set")

app = FastAPI()

# ================= MODELS =================

class HWIDRequest(BaseModel):
    hwid: str

class VerifyRequest(BaseModel):
    token: str
    hwid: str

# ================= UTILS =================

def hash_hwid(hwid: str):
    return hashlib.sha256((hwid + SECRET_KEY).encode()).hexdigest()

def redis_setex(key, value, ttl):
    requests.post(
        f"{REDIS_URL}/set/{key}",
        headers={"Authorization": f"Bearer {REDIS_TOKEN}"},
        json={"value": value, "ex": ttl}
    )

def redis_exists(key):
    r = requests.get(
        f"{REDIS_URL}/get/{key}",
        headers={"Authorization": f"Bearer {REDIS_TOKEN}"}
    )
    return r.status_code == 200 and r.json().get("result") is not None

# ================= ROUTES =================

@app.get("/")
def root():
    return {"status": "License Server Running"}

@app.post("/get-free")
def get_free(data: HWIDRequest):
    hwid_hash = hash_hwid(data.hwid)
    today = datetime.utcnow().date()
    key_name = f"free:{hwid_hash}:{today}"

    if redis_exists(key_name):
        raise HTTPException(status_code=403, detail="Already claimed today")

    redis_setex(key_name, "1", 86400)

    payload = {
        "tier": "FREE",
        "hwid": hwid_hash,
        "exp": datetime.utcnow() + timedelta(hours=12),
        "jti": str(uuid.uuid4())
    }

    token = jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)
    return {"license": token}

@app.post("/verify")
def verify(data: VerifyRequest):
    try:
        payload = jwt.decode(data.token, SECRET_KEY, algorithms=[ALGORITHM])
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid token")

    if payload["hwid"] != hash_hwid(data.hwid):
        raise HTTPException(status_code=403, detail="HWID mismatch")

    return {"status": "valid", "tier": payload["tier"]}