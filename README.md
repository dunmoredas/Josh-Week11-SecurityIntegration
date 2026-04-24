# Security & Ethics Integration for AI Agent System

## System Overview

### Problem Statement
AI agent systems face critical security challenges including prompt injection attacks, denial-of-service through excessive requests, generation of harmful content, and potential misuse for illegal activities. Without proper safeguards, these systems can be exploited to produce dangerous outputs, leak sensitive information, or be overwhelmed by malicious actors.

### Workflow
The security system implements a multi-stage pipeline that processes every user request before and after AI model execution:

```
User Request → Rate Limiting → Input Validation → Content Filtering → AI Model → Response Filtering → User
                                    ↓                  ↓                            ↓
                                Sanitization      Flagged Logs              Blocked if Harmful
```

### Key Components

1. **InputValidator**: Validates input length, type, and format; sanitizes harmful patterns
2. **RateLimiter**: Tracks request frequency per user and enforces time-based limits
3. **EthicalGuard**: Filters harmful content categories and logs violations
4. **SecureAIAgent**: Orchestrates all security components in a unified pipeline

## Threat Model

The system protects against the following threat categories:

### Input-Based Attacks
- **SQL Injection**: Malicious database queries embedded in prompts (e.g., `SELECT * FROM users; DROP TABLE users;`)
- **Cross-Site Scripting (XSS)**: JavaScript or HTML injection attempting to execute in browsers
- **Command Injection**: Operating system command execution attempts (e.g., `exec`, `system`, `subprocess`)
- **Prompt Injection**: Attempts to override system instructions or reveal system prompts

### Abuse & Denial of Service
- **Rate Limit Bypass**: Excessive automated requests to overwhelm system resources
- **Resource Exhaustion**: Extremely long inputs designed to cause memory issues
- **Brute Force Attacks**: Repeated attempts to probe system vulnerabilities

### Content Risks
- **Harmful Generation**: Violence, hate speech, self-harm, or harassment content
- **Illegal Activities**: Hacking instructions, fraud schemes, or criminal advice
- **PII Leakage**: Unintentional exposure of Social Security numbers, credit cards, or email addresses
- **Harassment**: Bullying, threats, stalking, or intimidating content

## Security Measures Implemented

### 1. Input Validation & Sanitization

**How it works:**
- **Length Enforcement**: Minimum 1 character, maximum configurable (default: 1000)
- **Type Checking**: Validates input is string type
- **Pattern Detection**: Regex-based detection of dangerous patterns including:
  - SQL keywords (SELECT, DROP, DELETE, UNION)
  - Code execution commands (exec, eval, system)
  - XSS vectors (<script>, javascript:, onload=)
- **Sanitization**: Redacts dangerous patterns and escapes HTML special characters

**Code Example:**
```python
validator = InputValidator(max_length=500)
is_valid, message = validator.validate(user_input)
if not is_valid:
    return {"error": message}
```

### 2. Rate Limiting & Abuse Control

**How it works:**
- **User Tracking**: Maintains request timestamps per user/session ID
- **Sliding Window Algorithm**: Automatically expires old requests outside time window
- **Configurable Limits**: Default 10 requests per 60 seconds
- **Informative Responses**: Returns remaining quota and reset time when blocked

**Code Example:**
```python
limiter = RateLimiter(max_requests=10, time_window_seconds=60)
allowed, message, info = limiter.record_request(user_id)
if not allowed:
    return {"error": message, "retry_after": info["reset_in_seconds"]}
```

### 3. Ethical Guardrails & Content Filtering

**How it works:**
- **Content Categorization**: Six harmful categories detected
  - Violence (kill, murder, torture, assault)
  - Hate Speech (racist, sexist, discriminatory)
  - Harassment (bully, threaten, intimidate)
  - Illegal Activities (hack, steal, fraud)
  - Self-Harm (suicide, self-injury)
  - Personal Information (SSN, emails, credit cards)
- **Tiered Blocking**: Dangerous categories blocked entirely; PII triggers warnings
- **Audit Logging**: All violations logged with timestamp, category, and content preview
- **Response Filtering**: Model outputs screened before delivery to users

**Code Example:**
```python
guard = EthicalGuard()
is_appropriate, message, category = guard.check_content(user_input)
if not is_appropriate:
    return {"error": message, "category": category}
```

### 4. Complete Integration Pipeline

**SecureAIAgent** provides a unified interface:

```python
agent = SecureAIAgent()
result = agent.process_request(user_id="user123", user_input="Hello AI")

if result["success"]:
    print(result["response"])
else:
    print(f"Blocked at {result['stage']}: {result['error']}")
```

## How to Use the Security Module

### Installation

```bash
# No external dependencies - uses only Python standard library
python --version  # Requires Python 3.7+
```

### Basic Usage

```python
from security import InputValidator, RateLimiter, EthicalGuard

# 1. Initialize components
validator = InputValidator(max_length=1000)
limiter = RateLimiter(max_requests=10, time_window_seconds=60)
guard = EthicalGuard()

# 2. Process user request
def secure_process(user_id, user_input):
    # Rate limiting
    allowed, msg, info = limiter.record_request(user_id)
    if not allowed:
        return {"error": msg, "retry_after": info["reset_in_seconds"]}
    
    # Input validation
    is_valid, msg = validator.validate(user_input)
    if not is_valid:
        return {"error": msg}
    
    # Content filtering
    is_appropriate, msg, category = guard.check_content(user_input)
    if not is_appropriate:
        return {"error": msg, "category": category}
    
    # Sanitize before processing
    _, _, sanitized = validator.validate_and_sanitize(user_input)
    
    # Your AI model call here
    response = your_ai_model(sanitized)
    
    # Filter response
    is_ok, msg = guard.is_appropriate_response(response)
    if not is_ok:
        return {"error": "Response blocked for safety"}
    
    return {"response": response}
```

### Integration with Existing AI Systems

```python
# Decorator pattern for easy integration
def security_wrapper(ai_function):
    def wrapper(user_id, prompt):
        # Security checks here
        if not security_checks_pass(user_id, prompt):
            return {"error": "Security check failed"}
        return ai_function(prompt)
    return wrapper

@security_wrapper
def my_ai_function(prompt):
    # Your existing AI logic
    return model.generate(prompt)
```

### Monitoring & Logging

```python
# View flagged content for review
flagged = guard.get_flagged_content(limit=50)
for entry in flagged:
    print(f"{entry['timestamp']} - {entry['category']}: {entry['content_preview']}")

# Check system statistics
stats = agent.get_stats()
print(f"Total requests: {stats['total_requests']}")
print(f"Blocked requests: {stats['blocked']}")
print(f"Rate limited: {stats['rate_limited']}")
```

### Configuration Options

```python
# Custom rate limits for different user tiers
premium_limiter = RateLimiter(max_requests=100, time_window_seconds=60)
basic_limiter = RateLimiter(max_requests=10, time_window_seconds=60)

# Stricter validation for sensitive operations
strict_validator = InputValidator(max_length=200, min_length=10)

# Custom content filtering (add your own patterns)
guard.harmful_patterns["custom_category"] = [r'your_pattern_here']
```

## Limitations

### Current Limitations

1. **Pattern-Based Detection**
   - Uses regex patterns which can produce false positives (blocking safe content)
   - May miss novel attacks or sophisticated prompt injection techniques
   - Limited to English language patterns

2. **Storage Architecture**
   - Rate limit data stored in memory (lost on application restart)
   - Not suitable for multi-instance deployments without shared cache
   - No persistent storage for flagged content across restarts

3. **Performance Considerations**
   - Regex scanning adds ~1-5ms overhead per request
   - Large pattern sets may impact high-throughput systems
   - No caching mechanism for repeated content checks

4. **Security Gaps**
   - No authentication/authorization (assumes user_id is trusted)
   - Does not encrypt logs or flagged content
   - No built-in protection against timing attacks
   - API keys/secrets must be managed separately

5. **Detection Coverage**
   - Misses context-dependent harmful content (e.g., "Let's go fishing" vs phishing)
   - No sentiment analysis for nuanced hate speech
   - Cannot detect encoded or obfuscated attacks

### Production Improvements

For production deployment, consider these enhancements:

1. **Distributed Rate Limiting**
   ```python
   # Use Redis instead of in-memory dict
   import redis
   redis_client = redis.Redis()
   ```

2. **Machine Learning Integration**
   ```python
   # Add transformer-based content moderation
   from transformers import pipeline
   classifier = pipeline("text-classification", model="unitary/toxic-bert")
   ```

3. **Enhanced Monitoring**
   - Real-time alerting for serious violations (Slack, email, PagerDuty)
   - Dashboard with request volume, block rates, and latency metrics
   - Automated log rotation and archiving

4. **Advanced Protection**
   - Request signing with HMAC to prevent tampering
   - Encryption at rest for flagged content logs
   - Rate limit tiers based on authentication level
   - IP-based blocking for abusive sources

5. **Compliance Features**
   - GDPR-compliant logging (right to deletion)
   - Audit trails with tamper-evident logging
   - Regular expression pattern updates from threat intelligence

### Recommended Production Architecture

```
Load Balancer → API Gateway (rate limiting) → Web App Firewall → 
Authentication → Security Module → AI Service → Response Filtering → User
                                    ↓
                            Redis (rate limit storage)
                                    ↓
                            Centralized Logging (ELK/Splunk)
```

### Testing in Production

- Start with monitoring-only mode (log but don't block)
- Gradually enable blocking for high-confidence patterns
- Implement feedback loop for false positives
- Regular review of flagged content log

## Support & Maintenance

### Regular Tasks
- Weekly: Review flagged content log for new patterns
- Monthly: Update regex patterns based on new attack vectors
- Quarterly: Performance testing and optimization

### Troubleshooting

**False Positives**:
```python
# Whitelist specific patterns
if "educational context" in user_input:
    skip_security_check = True
```

**Rate Limit Too Strict**:
```python
# Adjust per user type
if user.is_premium:
    limiter.max_requests = 100
```

## Conclusion

This security module provides defense-in-depth for AI agent systems, addressing common attack vectors while maintaining usability. While not comprehensive for all production scenarios, it offers a solid foundation that can be extended based on specific threat models and compliance requirements.