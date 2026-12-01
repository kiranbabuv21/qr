import os
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router
from app.database.store import init_db
from app.ml.model_manager import ensure_model


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    ensure_model()
    yield


app = FastAPI(
    title="GhostLink AI",
    description="AI-assisted QR code and URL security analysis",
    version="1.0.0",
    lifespan=lifespan,
)

default_origins = (
    "http://localhost:5173,http://127.0.0.1:5173,"
    "http://localhost:5174,http://127.0.0.1:5174"
)
cors_origins = [
    origin.strip().rstrip("/")
    for origin in os.getenv("CORS_ORIGINS", default_origins).split(",")
    if origin.strip()
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api")
