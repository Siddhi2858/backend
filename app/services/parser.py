import re
import os
from typing import List, Dict
from app.config import settings
import logging

logger = logging.getLogger(__name__)

class CodeParser:
    SUPPORTED_EXTENSIONS = {'.py', '.js', '.java', '.cpp', '.c', '.go', '.rb', '.php', '.ts', '.jsx', '.tsx'}
    
    def __init__(self):
        self.max_chunk_size = settings.MAX_TOKENS_PER_CHUNK * 4  # Approx 4 chars per token
    
    def extract_files(self, repo_path: str) -> List[Dict]:
        """Extract all supported code files from repository"""
        files = []
        
        for root, _, filenames in os.walk(repo_path):
            # Skip hidden directories and common non-code directories
            if any(part.startswith('.') for part in root.split(os.sep)):
                continue
            if 'node_modules' in root or '__pycache__' in root or 'venv' in root:
                continue
                
            for filename in filenames:
                ext = os.path.splitext(filename)[1].lower()
                if ext in self.SUPPORTED_EXTENSIONS:
                    file_path = os.path.join(root, filename)
                    try:
                        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                            content = f.read()
                        
                        rel_path = os.path.relpath(file_path, repo_path)
                        files.append({
                            'path': rel_path,
                            'content': content,
                            'extension': ext,
                            'size': len(content)
                        })
                    except Exception as e:
                        logger.error(f"Error reading {file_path}: {e}")
        
        logger.info(f"Extracted {len(files)} files from repository")
        return files
    
    def clean_code(self, code: str) -> str:
        """Remove comments and extra whitespace"""
        # Remove single-line comments (Python, JS, Java, etc.)
        code = re.sub(r'#[^\n]*', '', code)
        code = re.sub(r'//[^\n]*', '', code)
        # Remove multi-line comments
        code = re.sub(r'/\*.*?\*/', '', code, flags=re.DOTALL)
        code = re.sub(r'""".*?"""', '', code, flags=re.DOTALL)
        code = re.sub(r"'''.*?'''", '', code, flags=re.DOTALL)
        # Normalize whitespace
        code = '\n'.join(line.strip() for line in code.splitlines() if line.strip())
        return code
    
    def chunk_code(self, code: str, file_path: str) -> List[Dict]:
        """Split code into chunks for LLM processing"""
        lines = code.splitlines()
        chunks = []
        current_chunk = []
        current_size = 0
        line_start = 1
        
        for i, line in enumerate(lines, 1):
            line_size = len(line)
            
            if current_size + line_size > self.max_chunk_size and current_chunk:
                chunks.append({
                    'content': '\n'.join(current_chunk),
                    'file_path': file_path,
                    'line_start': line_start,
                    'line_end': i - 1
                })
                # Keep overlap for context
                overlap_lines = current_chunk[-settings.CHUNK_OVERLAP:] if len(current_chunk) > settings.CHUNK_OVERLAP else current_chunk
                current_chunk = overlap_lines + [line]
                current_size = sum(len(l) for l in current_chunk)
                line_start = i - len(overlap_lines)
            else:
                current_chunk.append(line)
                current_size += line_size
        
        if current_chunk:
            chunks.append({
                'content': '\n'.join(current_chunk),
                'file_path': file_path,
                'line_start': line_start,
                'line_end': len(lines)
            })
        
        return chunks
    
    def parse_repository(self, repo_path: str) -> List[Dict]:
        """Main method to parse repository into processable chunks"""
        files = self.extract_files(repo_path)
        all_chunks = []
        
        for file_info in files:
            cleaned = self.clean_code(file_info['content'])
            if len(cleaned) < 50:  # Skip very small files
                continue
            
            chunks = self.chunk_code(cleaned, file_info['path'])
            all_chunks.extend(chunks)
        
        logger.info(f"Created {len(all_chunks)} chunks from repository")
        return all_chunks