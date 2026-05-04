from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.routes import scan, report
from app.database.db import db
import logging

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)

app = FastAPI(
    title="Cyber Vulnerability Analysis System",
    description="Hybrid LLM + ML Based Cyber Vulnerability Analysis for GitHub Repositories",
    version="1.0.0"
)

# CORS for frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://frontend:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include routers
app.include_router(scan.router, tags=["Scan"])
app.include_router(report.router, tags=["Report"])

@app.get("/health")
async def health_check():
    return {"status": "healthy", "service": "vulnerability-scanner"}

@app.on_event("shutdown")
async def shutdown_event():
    db.close()