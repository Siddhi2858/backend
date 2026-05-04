import os
from dotenv import load_dotenv

load_dotenv()

class Settings:
    # ❌ Old (keep if you want fallback, but not required)
    OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")

    # ✅ NEW (IMPORTANT)
    GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")

    # Database
    MONGO_URI = os.getenv("MONGO_URI", "mongodb://localhost:27017")
    DATABASE_NAME = os.getenv("DATABASE_NAME", "vulnerability_scanner")

    # ML model
    MODEL_PATH = os.getenv("MODEL_PATH", "/app/ml/model.pkl")

    # Temp storage
    TEMP_DIR = os.getenv("TEMP_DIR", "/tmp/scans")

    # Chunk settings
    MAX_TOKENS_PER_CHUNK = int(os.getenv("MAX_TOKENS_PER_CHUNK", "4000"))
    CHUNK_OVERLAP = int(os.getenv("CHUNK_OVERLAP", "200"))

settings = Settings()