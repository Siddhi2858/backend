from pymongo import MongoClient, ASCENDING
from pymongo.errors import ConnectionFailure
from app.config import settings
import logging

logger = logging.getLogger(__name__)

class Database:
    def __init__(self):
        self.client = None
        self.db = None
        self.connect()
    
    def connect(self):
        try:
            self.client = MongoClient(settings.MONGO_URI, serverSelectionTimeoutMS=5000)
            self.client.admin.command('ping')
            self.db = self.client[settings.DATABASE_NAME]
            self._create_indexes()
            logger.info("Connected to MongoDB successfully")
        except ConnectionFailure as e:
            logger.error(f"Could not connect to MongoDB: {e}")
            raise
    
    def _create_indexes(self):
        self.db.scans.create_index([("scan_id", ASCENDING)], unique=True)
        self.db.vulnerabilities.create_index([("scan_id", ASCENDING)])
        self.db.vulnerabilities.create_index([("severity", ASCENDING)])
    
    def get_collection(self, name: str):
        return self.db[name]
    
    def close(self):
        if self.client:
            self.client.close()

db = Database()