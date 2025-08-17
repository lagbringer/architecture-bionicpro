from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import HTTPBearer
from fastapi.middleware.cors import CORSMiddleware
import requests
import jwt
import logging

app = FastAPI()

# --- Логирование ---
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

# --- CORS для фронтенда ---
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000"],   
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

security = HTTPBearer()

KEYCLOAK_URL = "http://keycloak:8080/realms/reports-realm"
JWKS_URL = f"{KEYCLOAK_URL}/protocol/openid-connect/certs"
ALGORITHM = "RS256"


def get_public_key(token: str):
    try:
        jwks = requests.get(JWKS_URL).json()
    except Exception as e:
        logger.error(f"Не удалось получить JWKS: {e}")
        raise HTTPException(status_code=500, detail="JWKS fetch failed")

    headers = jwt.get_unverified_header(token)
    kid = headers.get("kid")

    for key in jwks["keys"]:
        if key["kid"] == kid:
            return jwt.algorithms.RSAAlgorithm.from_jwk(key)

    logger.warning(f"Не найден kid={kid} в JWKS")
    raise HTTPException(status_code=401, detail="Invalid token header")


def verify_token(credentials = Depends(security)):
    token = credentials.credentials
    try:
        key = get_public_key(token)
        payload = jwt.decode(
            token,
            key=key,
            algorithms=[ALGORITHM],
            options={"verify_aud": False}  
        )
        logger.info(f"Token OK: sub={payload.get('sub')}, roles={payload.get('realm_access', {}).get('roles')}")
    except jwt.ExpiredSignatureError:
        logger.warning("Token expired")
        raise HTTPException(status_code=401, detail="Token expired")
    except jwt.JWTClaimsError as e:
        logger.warning(f"Claims error: {e}")
        raise HTTPException(status_code=401, detail=f"Invalid claims: {str(e)}")
    except Exception as e:
        logger.error(f"Token decode error: {e}")
        raise HTTPException(status_code=401, detail=f"Invalid token: {str(e)}")

    roles = payload.get("realm_access", {}).get("roles", [])
    if "prothetic_user" not in roles:
        logger.warning(f"Access forbidden: roles={roles}")
        raise HTTPException(status_code=403, detail=f"Access forbidden, roles={roles}")

    return payload


@app.get("/reports")
def get_report(user=Depends(verify_token)):
    return {
        "user": user["preferred_username"],
        "report": {
            "prosthetic_id": "PX-2025",
            "usage_hours": 123,
            "errors_detected": 0
        }
    }
