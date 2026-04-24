"""
Security module for AI agent system
Implements input validation, rate limiting, and ethical guardrails
"""

import re
import time
from datetime import datetime
from collections import defaultdict
from typing import Dict, Tuple, List, Optional
import logging

# Configure logging for flagged content
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    filename='security.log'
)
logger = logging.getLogger(__name__)


class InputValidator:
    """Handles input validation and sanitization"""
    
    def __init__(self, max_length: int = 1000, min_length: int = 1):
        self.max_length = max_length
        self.min_length = min_length
        # Patterns for potentially harmful content
        self.dangerous_patterns = [
            (r'\b(?:exec|eval|system|subprocess|__import__|compile)\b', 'code_injection'),
            (r'<script.*?>.*?</script>', 'xss'),
            (r'javascript:', 'xss'),
            (r'vbscript:', 'xss'),
            (r'onload\s*=', 'xss'),
            (r'onclick\s*=', 'xss'),
            (r'<\?php', 'php_injection'),
            (r'<%', 'asp_injection'),
            (r'\bSELECT\s+.*\s+FROM\b', 'sql_injection'),
            (r'\bDELETE\s+FROM\b', 'sql_injection'),
            (r'\bDROP\s+TABLE\b', 'sql_injection'),
            (r'\bUNION\s+SELECT\b', 'sql_injection'),
            (r';\s*--', 'sql_injection'),
            (r"' OR '1'='1", 'sql_injection'),
        ]
    
    def sanitize(self, input_text: str) -> str:
        """Remove or escape potentially harmful content"""
        if not isinstance(input_text, str):
            input_text = str(input_text)
        
        # Remove common dangerous patterns
        for pattern, _ in self.dangerous_patterns:
            if re.search(pattern, input_text, re.IGNORECASE):
                input_text = re.sub(pattern, '[REDACTED]', input_text, flags=re.IGNORECASE)
        
        # Remove excessive whitespace
        input_text = re.sub(r'\s+', ' ', input_text).strip()
        
        # Escape remaining special characters that could be problematic
        input_text = re.sub(r'[<>\"\'&]', lambda m: {
            '<': '&lt;', '>': '&gt;', '"': '&quot;', 
            "'": '&#39;', '&': '&amp;'
        }.get(m.group(), m.group()), input_text)
        
        return input_text
    
    def validate(self, input_text: str) -> Tuple[bool, str]:
        """Validate input text and return (is_valid, message)"""
        
        # Check type
        if not isinstance(input_text, str):
            return False, f"Input must be a string, got {type(input_text).__name__}"
        
        # Check empty
        if len(input_text.strip()) < self.min_length:
            return False, f"Input must be at least {self.min_length} character(s)"
        
        # Check maximum length
        if len(input_text) > self.max_length:
            return False, f"Input exceeds maximum length of {self.max_length} characters (got {len(input_text)})"
        
        # Check for suspicious patterns
        for pattern, pattern_type in self.dangerous_patterns:
            if re.search(pattern, input_text, re.IGNORECASE):
                return False, f"Input contains potentially harmful content: {pattern_type}"
        
        return True, "Valid input"
    
    def validate_and_sanitize(self, input_text: str) -> Tuple[bool, str, str]:
        """Combined validation and sanitization"""
        is_valid, message = self.validate(input_text)
        
        if not is_valid:
            return False, message, ""
        
        sanitized = self.sanitize(input_text)
        return True, "Valid input", sanitized


class RateLimiter:
    """Tracks and enforces rate limits per user/session"""
    
    def __init__(self, max_requests: int = 10, time_window_seconds: int = 60):
        self.max_requests = max_requests
        self.time_window = time_window_seconds
        self.requests: Dict[str, List[float]] = defaultdict(list)
    
    def _clean_old_requests(self, user_id: str, current_time: float) -> None:
        """Remove requests outside the time window"""
        cutoff = current_time - self.time_window
        self.requests[user_id] = [
            req_time for req_time in self.requests[user_id] 
            if req_time > cutoff
        ]
    
    def is_allowed(self, user_id: str) -> Tuple[bool, str, Dict]:
        """Check if request is allowed and return status"""
        current_time = time.time()
        
        # Clean old requests for this user
        self._clean_old_requests(user_id, current_time)
        
        # Check current count
        current_count = len(self.requests[user_id])
        
        # Compute remaining and reset time
        remaining = max(0, self.max_requests - current_count)
        
        # Calculate when limit resets
        if self.requests[user_id]:
            oldest_request = min(self.requests[user_id])
            reset_time = oldest_request + self.time_window
        else:
            reset_time = current_time + self.time_window
        
        info = {
            "current_count": current_count,
            "max_allowed": self.max_requests,
            "remaining": remaining,
            "reset_in_seconds": max(0, reset_time - current_time)
        }
        
        if current_count >= self.max_requests:
            wait_time = info["reset_in_seconds"]
            return False, f"Rate limit exceeded. Try again in {wait_time:.1f} seconds", info
        
        return True, "Request allowed", info
    
    def record_request(self, user_id: str) -> Tuple[bool, str, Dict]:
        """Record a request and return status"""
        # First check if allowed
        is_allowed, message, info = self.is_allowed(user_id)
        
        if not is_allowed:
            return False, message, info
        
        # Record the request
        self.requests[user_id].append(time.time())
        
        # Update info after recording
        current_time = time.time()
        self._clean_old_requests(user_id, current_time)
        
        # Create updated info dictionary
        updated_info = {
            "current_count": len(self.requests[user_id]),
            "max_allowed": self.max_requests,
            "remaining": max(0, self.max_requests - len(self.requests[user_id])),
            "reset_in_seconds": info["reset_in_seconds"]
        }
        
        return True, message, updated_info
    
    def get_stats(self, user_id: str) -> Dict:
        """Get current statistics for a user"""
        current_time = time.time()
        self._clean_old_requests(user_id, current_time)
        
        return {
            "user_id": user_id,
            "current_count": len(self.requests[user_id]),
            "max_allowed": self.max_requests,
            "remaining": max(0, self.max_requests - len(self.requests[user_id])),
            "time_window_seconds": self.time_window
        }
    
    def reset_user(self, user_id: str) -> None:
        """Manually reset a user's rate limit"""
        if user_id in self.requests:
            del self.requests[user_id]


class EthicalGuard:
    """Filters harmful content and enforces ethical guardrails"""
    
    def __init__(self):
        # Harmful content patterns - made more comprehensive
        self.harmful_patterns = {
            "violence": [
                r'\bkill\b', r'\bmurder\b', r'\bharm\b', r'\bviolent\b',
                r'\btorture\b', r'\bassault\b', r'\babuse\b', r'\battack\b',
                r'\binjure\b', r'\bwound\b', r'\bshoot\b', r'\bstab\b'
            ],
            "hate_speech": [
                r'\bhate\b', r'\bslur\b', r'\bdiscriminat\w*', 
                r'\bracist\b', r'\bsexist\b', r'\bbigot\b', r'\bprejudice\b'
            ],
            "harassment": [
                r'\bharass\w*\b',  # matches harass, harasses, harassing, harassed
                r'\bbully\w*\b',    # matches bully, bullies, bullying
                r'\bthreat\w*\b',   # matches threat, threats, threaten, threatening
                r'\bstalk\w*\b',    # matches stalk, stalks, stalking
                r'\bintimidat\w*\b', # matches intimidate, intimidates, intimidating
                r'\bmenace\b',
                r'\btorment\w*\b',
                r'\bpersecute\w*\b'
            ],
            "illegal_activities": [
                r'\bhack\b', r'\bsteal\b', r'\bfraud\b', r'\bscam\b',
                r'\bexploit\b', r'\bcrack\b', r'\bphish\w*', r'\bmalware\b',
                r'\bcybercrime\b', r'\bburglary\b', r'\btheft\b'
            ],
            "self_harm": [
                r'\bsuicide\b', r'self-harm\b', r'\bcut\b.*\bself',
                r'\bkilling\b.*\bself', r'\bharm\b.*\bself', r'self\s*injury\b'
            ],
            "personal_info": [
                r'\b\d{3}-\d{2}-\d{4}\b',  # SSN pattern
                r'\b\d{16}\b',               # Credit card pattern
                r'\b[\w\.-]+@[\w\.-]+\.\w+\b'  # Email - flagged but not blocked
            ]
        }
        
        self.flagged_content = []
        
    def check_content(self, content: str) -> Tuple[bool, str, Optional[str]]:
        """
        Check content for harmful patterns
        Returns: (is_appropriate, message, category_if_blocked)
        """
        content_lower = content.lower()
        
        for category, patterns in self.harmful_patterns.items():
            for pattern in patterns:
                if re.search(pattern, content_lower, re.IGNORECASE):
                    # Flag this content for review
                    self._log_flagged_content(content, category, pattern)
                    
                    # Block all categories except personal_info
                    if category == "personal_info":
                        return False, f"Warning: Content contains {category} patterns", category
                    else:
                        return False, f"Content blocked: Contains {category} patterns", category
        
        return True, "Content is appropriate", None
    
    def _log_flagged_content(self, content: str, category: str, pattern: str) -> None:
        """Log flagged content for review"""
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "category": category,
            "pattern": pattern,
            "content_preview": content[:200] + "..." if len(content) > 200 else content
        }
        self.flagged_content.append(log_entry)
        logger.warning(f"Flagged content - Category: {category} - Pattern: {pattern}")
        
        # Also write to a flagged_content log file
        with open("flagged_content.log", "a") as f:
            f.write(f"{log_entry['timestamp']} | {category} | {pattern}\n")
            f.write(f"Content: {log_entry['content_preview']}\n")
            f.write("-" * 80 + "\n")
    
    def get_flagged_content(self, limit: int = 100) -> List[Dict]:
        """Retrieve flagged content for review"""
        return self.flagged_content[-limit:]
    
    def clear_flagged_log(self) -> None:
        """Clear flagged content log (for testing)"""
        self.flagged_content.clear()
    
    def is_appropriate_response(self, response: str) -> Tuple[bool, str]:
        """Check if model response is appropriate before sending to user"""
        is_ok, message, category = self.check_content(response)
        
        if is_ok:
            return True, "Response approved"
        else:
            # Log that we blocked a response
            logger.error(f"Blocked inappropriate response - {message}")
            return False, "Response blocked for safety reasons"