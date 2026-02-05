
import json
import logging
from datetime import datetime
from typing import Dict, Any, Optional

from fastapi import FastAPI, Request, HTTPException, Depends, status
from fastapi.responses import JSONResponse
from fastapi.security import APIKeyHeader

# --- Configuration ---
API_KEY = "secret-honey-key"
API_KEY_NAME = "x-api-key"
LOG_FILE = "honeypot_logs.json"

# --- Setup Logging ---
# Configure basic logging to console, will also write to JSON file
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# --- FastAPI App Initialization ---
app = FastAPI(
    title="Honeypot API",
    description="A simple Honeypot API for a hackathon challenge.",
    version="1.0.0"
)

# --- Security Dependency ---
api_key_header = APIKeyHeader(name=API_KEY_NAME, auto_error=True)

async def get_api_key(api_key: str = Depends(api_key_header)):
    if api_key == API_KEY:
        return api_key
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Unauthorized: Invalid or missing API key",
    )

# --- Honeypot Logging Function ---
async def log_request_data(request: Request, response_status_code: int):
    """
    Logs details of the incoming request to a JSON file.
    """
    try:
        # Get client IP address
        client_host = request.client.host if request.client else "unknown"

        # Get headers
        headers = dict(request.headers)

        # Get request body (if any)
        body = {}
        try:
            body = await request.json()
        except json.JSONDecodeError:
            try:
                body_bytes = await request.body()
                if body_bytes:
                    body = {"raw_body": body_bytes.decode(errors='ignore')}
            except Exception:
                body = {"error": "Could not parse request body"}

        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "source_ip": client_host,
            "http_method": request.method,
            "path": request.url.path,
            "headers": headers,
            "request_body": body,
            "response_status_code": response_status_code
        }

        # Append to JSON file
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(log_entry) + "\n")
        logger.info(f"Logged request from {client_host} to {LOG_FILE}")

    except Exception as e:
        logger.error(f"Failed to log request: {e}")

# --- Middleware for Logging (captures all requests, even failed ones) ---
@app.middleware("http")
async def log_middleware(request: Request, call_next):
    try:
        response = await call_next(request)
        await log_request_data(request, response.status_code)
        return response
    except HTTPException as e:
        # For HTTPExceptions, log and then re-raise
        await log_request_data(request, e.status_code)
        raise e
    except Exception as e:
        # For other unhandled exceptions, log as 500
        await log_request_data(request, status.HTTP_500_INTERNAL_SERVER_ERROR)
        logger.exception("Unhandled exception during request processing.")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Internal Server Error"
        )


# --- Generic Honeypot Endpoint ---
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
async def catch_all(
    path: str,
    request: Request,
    api_key: str = Depends(get_api_key) # Requires authentication
):
    """
    A generic endpoint that catches all methods and paths when authenticated.
    Returns a success message.
    """
    logger.info(f"Authenticated request received at /{path}")
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": "active", "msg": "Honeypot operational"}
    )

@app.get("/honey")
async def honey_root(api_key: str = Depends(get_api_key)):
    """
    Alternative generic endpoint for the root path.
    """
    logger.info(f"Authenticated request received at /honey")
    return JSONResponse(
        status_code=status.HTTP_200_OK,
        content={"status": "active", "msg": "Honeypot operational"}
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
