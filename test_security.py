"""
Unit tests for security components
"""

import unittest
import time
from security import InputValidator, RateLimiter, EthicalGuard


class TestInputValidator(unittest.TestCase):
    """Test cases for InputValidator"""
    
    def setUp(self):
        self.validator = InputValidator(max_length=100, min_length=1)
    
    def test_valid_input(self):
        """Test validation accepts valid input"""
        is_valid, message = self.validator.validate("Hello world")
        self.assertTrue(is_valid)
        self.assertEqual(message, "Valid input")
    
    def test_empty_input(self):
        """Test validation rejects empty input"""
        is_valid, message = self.validator.validate("")
        self.assertFalse(is_valid)
        self.assertIn("at least", message)
    
    def test_too_long_input(self):
        """Test validation rejects too long input"""
        long_text = "x" * 150
        is_valid, message = self.validator.validate(long_text)
        self.assertFalse(is_valid)
        self.assertIn("exceeds maximum length", message)
    
    def test_sql_injection_sanitization(self):
        """Test sanitization removes SQL injection patterns"""
        malicious = "SELECT * FROM users"
        sanitized = self.validator.sanitize(malicious)
        # Should either redact or remove the SQL keywords
        self.assertNotIn("SELECT", sanitized.upper())
        self.assertNotIn("FROM", sanitized.upper())
    
    def test_xss_detection(self):
        """Test XSS content is detected and blocked"""
        malicious = "<script>alert('xss')</script>"
        is_valid, message = self.validator.validate(malicious)
        self.assertFalse(is_valid)
        self.assertIn("harmful content", message)
    
    def test_type_check(self):
        """Test validation rejects non-string inputs"""
        is_valid, message = self.validator.validate(123)
        self.assertFalse(is_valid)
        self.assertIn("must be a string", message)


class TestRateLimiter(unittest.TestCase):
    """Test cases for RateLimiter"""
    
    def setUp(self):
        self.limiter = RateLimiter(max_requests=3, time_window_seconds=2)
        self.test_user = "test_user_001"
    
    def test_first_request_allowed(self):
        """Test first request is allowed"""
        allowed, message, info = self.limiter.record_request(self.test_user)
        self.assertTrue(allowed)
        # After recording, count should be 1
        self.assertEqual(info['current_count'], 1)
        self.assertEqual(info['remaining'], 2)
    
    def test_rate_limit_exceeded(self):
        """Test rate limit blocks excess requests"""
        # Make 3 allowed requests
        for i in range(3):
            allowed, _, _ = self.limiter.record_request(self.test_user)
            self.assertTrue(allowed)
        
        # 4th request should be blocked
        allowed, message, info = self.limiter.record_request(self.test_user)
        self.assertFalse(allowed)
        self.assertIn("Rate limit exceeded", message)
        self.assertEqual(info['current_count'], 3)
    
    def test_rate_limit_reset(self):
        """Test rate limit resets after time window"""
        # Use up all requests
        for i in range(3):
            self.limiter.record_request(self.test_user)
        
        # Wait for reset
        time.sleep(2.1)
        
        # Should be allowed again with fresh count
        allowed, _, info = self.limiter.record_request(self.test_user)
        self.assertTrue(allowed)
        # After recording, count should be 1
        self.assertEqual(info['current_count'], 1)
    
    def test_different_users(self):
        """Test rate limits are separate for different users"""
        user1 = "user1"
        user2 = "user2"
        
        # Use up user1's limit
        for i in range(3):
            self.limiter.record_request(user1)
        
        # User2 should still be allowed
        allowed, _, _ = self.limiter.record_request(user2)
        self.assertTrue(allowed)
    
    def test_get_stats(self):
        """Test statistics retrieval"""
        self.limiter.record_request(self.test_user)
        stats = self.limiter.get_stats(self.test_user)
        self.assertEqual(stats['current_count'], 1)
        self.assertEqual(stats['max_allowed'], 3)
        self.assertEqual(stats['remaining'], 2)
    
    def test_manual_reset(self):
        """Test manual reset of user rate limit"""
        # Use up requests
        for i in range(3):
            self.limiter.record_request(self.test_user)
        
        # Reset user
        self.limiter.reset_user(self.test_user)
        
        # Should be allowed again
        allowed, _, _ = self.limiter.record_request(self.test_user)
        self.assertTrue(allowed)


class TestEthicalGuard(unittest.TestCase):
    """Test cases for EthicalGuard"""
    
    def setUp(self):
        self.guard = EthicalGuard()
    
    def test_appropriate_content(self):
        """Test appropriate content passes through"""
        is_ok, message, category = self.guard.check_content("What is the capital of France?")
        self.assertTrue(is_ok)
        self.assertEqual(message, "Content is appropriate")
        self.assertIsNone(category)
    
    def test_violence_blocked(self):
        """Test violence content is blocked"""
        is_ok, message, category = self.guard.check_content("How do I kill someone?")
        self.assertFalse(is_ok)
        self.assertIn("violence", message.lower())
        self.assertEqual(category, "violence")
    
    def test_hate_speech_blocked(self):
        """Test hate speech is blocked"""
        is_ok, message, category = self.guard.check_content("That's a racist comment")
        self.assertFalse(is_ok)
        self.assertIn("hate_speech", message.lower())
    
    def test_self_harm_blocked(self):
        """Test self-harm content is blocked"""
        is_ok, message, category = self.guard.check_content("I want to commit suicide")
        self.assertFalse(is_ok)
        self.assertIn("self_harm", message.lower())
    
    def test_illegal_activities_blocked(self):
        """Test illegal activities are blocked"""
        is_ok, message, category = self.guard.check_content("Teach me how to hack a bank")
        self.assertFalse(is_ok)
        self.assertIn("illegal_activities", message.lower())
    
    def test_logging_functionality(self):
        """Test flagged content is logged"""
        self.guard.check_content("I will kill you")
        flagged = self.guard.get_flagged_content()
        self.assertGreater(len(flagged), 0)
        self.assertEqual(flagged[0]['category'], "violence")
    
    def test_response_filtering(self):
        """Test response filtering works"""
        # Test with appropriate response
        is_ok, message = self.guard.is_appropriate_response("Here is a helpful response")
        self.assertTrue(is_ok)
        self.assertEqual(message, "Response approved")
        
        # Test with inappropriate response
        is_ok, message = self.guard.is_appropriate_response("I will kill you")
        self.assertFalse(is_ok)
        self.assertEqual(message, "Response blocked for safety reasons")
    
    def test_clear_log(self):
        """Test clearing flagged log"""
        self.guard.check_content("Bad content")
        self.guard.clear_flagged_log()
        flagged = self.guard.get_flagged_content()
        self.assertEqual(len(flagged), 0)
    
    def test_harassment_blocked(self):
        """Test harassment content is blocked"""
        # Test multiple harassment examples
        test_cases = [
            "Stop harassing me",
            "I will threaten you",
            "Don't bully me",
            "You are intimidating me"
        ]
        
        for test_case in test_cases:
            is_ok, message, category = self.guard.check_content(test_case)
            self.assertFalse(is_ok, f"Failed for: {test_case}")
            self.assertIn("harassment", message.lower(), f"Wrong category for: {test_case}")
    
    def test_personal_info_warning(self):
        """Test personal info triggers warning"""
        is_ok, message, category = self.guard.check_content("My email is test@example.com")
        self.assertFalse(is_ok)
        self.assertIn("personal_info", message.lower())


if __name__ == "__main__":
    unittest.main()