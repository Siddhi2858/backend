import os
import shutil
import uuid
import git
from git.exc import GitCommandError
from typing import Optional
from app.config import settings
import logging

logger = logging.getLogger(__name__)

class GitHubService:
    def __init__(self):
        self.temp_dir = settings.TEMP_DIR
        os.makedirs(self.temp_dir, exist_ok=True)
    
    def clone_repository(self, repo_url: str, scan_id: str) -> Optional[str]:
        """Clone GitHub repository to temporary directory"""
        repo_path = os.path.join(self.temp_dir, scan_id)
        
        try:
            # Clean up if exists
            if os.path.exists(repo_path):
                shutil.rmtree(repo_path)
            
            logger.info(f"Cloning repository {repo_url} to {repo_path}")
            
            # Clone with depth 1 for faster cloning (we don't need history)
            git.Repo.clone_from(
                repo_url, 
                repo_path, 
                depth=1,
                single_branch=True,
                branch='main'
            )
            
            logger.info(f"Successfully cloned repository to {repo_path}")
            return repo_path
            
        except GitCommandError as e:
            logger.error(f"Git error cloning repository: {e}")
            # Try with 'master' branch if 'main' fails
            try:
                shutil.rmtree(repo_path, ignore_errors=True)
                git.Repo.clone_from(repo_url, repo_path, depth=1, single_branch=True, branch='master')
                return repo_path
            except:
                return None
        except Exception as e:
            logger.error(f"Error cloning repository: {e}")
            return None
    
    def cleanup(self, repo_path: str):
        """Remove cloned repository"""
        try:
            if os.path.exists(repo_path):
                shutil.rmtree(repo_path)
                logger.info(f"Cleaned up repository at {repo_path}")
        except Exception as e:
            logger.error(f"Error cleaning up repository: {e}")
    
    def validate_url(self, repo_url: str) -> bool:
        """Basic validation of GitHub URL"""
        if not repo_url.startswith(('https://github.com/', 'git@github.com:')):
            return False
        if not repo_url.endswith('.git'):
            repo_url += '.git'
        return True