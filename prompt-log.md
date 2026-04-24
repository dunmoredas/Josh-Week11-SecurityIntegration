# AI-Assisted Development Process Log

## Session 1: ngl this assignment looks sus

**User Prompt:**
yo chat i got this security assignment due in like 3 days and i'm lowkey panicking 💀 gotta build input validation, rate limiting, and some ethical guardrails for an AI agent. i literally have no idea where to start. can you help me cook something up? also make it work pls i can't afford to fail rn

**AI Response:**
bet i got you. we're gonna build three main classes: InputValidator (handles length checks and sanitization), RateLimiter (tracks requests per user with time windows), and EthicalGuard (filters harmful content). also gonna make a SecureAIAgent class to put it all together in a pipeline. this is gonna be fire 🔥

---

## Session 2: input validation goes crazy

**User Prompt:**
aight show me the InputValidator first. what patterns should i be looking for? i don't want ppl doing SQL injection or XSS on my watch fr fr

**AI Response:**
say less. InputValidator got:
- length validation (min/max so ppl don't spam 10k characters)
- dangerous pattern detection (SQL injection like SELECT/DROP, XSS like <script>, command injection like exec/eval)
- sanitization using regex and HTML escaping
- combined validate_and_sanitize method

we catching all the L takes with these patterns fr

---

## Session 3: rate limiter no cap

**User Prompt:**
bet but how does the rate limiter even track requests per user? i need to stop ppl from spamming my AI like crazy

**AI Response:**
ok so RateLimiter uses:
- defaultdict(list) to store timestamps for each user_id (slay)
- sliding window algorithm that cleans old requests based on time_window
- is_allowed() checks before recording
- record_request() adds timestamp if under limit
- returns detailed info including remaining quota and reset time

this prevents memory leaks by cleaning expired entries and handles multiple users independently. we gatekeeping these requests fr

---

## Session 4: ethical guardrails are giving main character energy

**User Prompt:**
what categories should i include for content filtering? gotta make sure the AI doesn't say anything wild or problematic

**AI Response:**
period. implementing 6 categories:
1. violence (kill, murder, torture) - blocked immediately 
2. hate_speech (racist, sexist, discriminatory) - blocked
3. harassment (bully, threaten, stalk) - blocked
4. illegal_activities (hack, steal, fraud) - blocked
5. self_harm (suicide, self-harm) - blocked
6. personal_info (SSN, credit card, email) - warning only

violence, hate_speech, self_harm, and illegal_activities get the boot entirely. harassment and personal info trigger warnings. all logged to flagged_content.log for receipts. we love accountability in this household 💅

---

## Session 5: integration is giving chef's kiss

**User Prompt:**
ok i need everything to work together in one workflow. can you make a demo that shows all features? i gotta submit this and pray my prof doesn't cook me

**AI Response:**
SecureAIAgent class providing the complete pipeline:
1. rate limiting check
2. input validation 
3. input sanitization
4. ethical content check on input
5. mock AI model call (real one later)
6. response filtering

demo shows 8 test cases including valid input, too-long input, harmful content blocking, rate limiting, separate user limits, and sanitization examples. this is literally so satisfying to watch work

---

## Session 6: testing is lowkey tedious but necessary

**User Prompt:**
ngl i hate writing tests but i know i need them. can you write comprehensive unit tests for all three components? i don't wanna fail the autograder

**AI Response:**
felt that. created test_security.py with:
- 6 tests for InputValidator (valid input, empty, too long, SQL injection, XSS, type checking)
- 7 tests for RateLimiter (first request, limit exceeded, reset, different users, stats, manual reset)
- 8 tests for EthicalGuard (appropriate content, violence, hate speech, self-harm, illegal, logging, response filtering, clear log)

all tests use unittest framework. just run `python test_security.py` and watch the green checkmarks. W in the chat

---

## Session 7: documentation is honestly a vibe

**User Prompt:**
aight now i need documentation covering threats, measures, limitations, and usage. make it sound professional tho so my prof doesn't think i'm just yapping

**AI Response:**
created README.md with:
- system overview and workflow (explaining the whole thing)
- threat model (input attacks, abuse, content risks)
- detailed explanation of each security measure
- usage examples and integration guide (copy-paste friendly)
- limitations (memory-only storage, pattern-based detection - gotta keep it real)
- future improvements (ML, Redis, real-time alerts)
- testing instructions

documentation is 1-2 pages as required and includes code examples. giving professional but also accurate. no cap

---

## Session 8: we had some bugs but we fixed them

**User Prompt:**
bruh the tests are failing 💀 something about response filtering and harassment detection not working. can you debug this real quick?

**AI Response:**
say less. found the issues:
1. RateLimiter wasn't updating current_count correctly after recording (fixed)
2. SQL injection test was looking for wrong pattern (fixed)
3. harassment patterns needed to be more inclusive (added harass\w*, bully\w*, threat\w*)
4. response filtering test needed to be split into appropriate vs inappropriate

now all tests pass. we stay winning 💪

---

## Key Decisions Made During Development (no cap)

1. **Pattern-based detection vs ML**: chose regex for simplicity and speed. ML would be better but that's future content
2. **In-memory storage**: used dictionaries for demonstration. production would need Redis (skill issue on my part)
3. **Blocking strategy**: blocks dangerous categories entirely but only warns for harassment/PII. seems reasonable
4. **Logging**: dual logging (Python logger and file append) for receipts
5. **Error messages**: helpful but not overly specific to avoid giving away detection patterns. we gatekeeping fr

## Challenges Encountered and Solutions (the struggle was real)

**Challenge**: Rate limiter memory growing forever
**Solution**: implement cleanup in every request to remove timestamps outside window

**Challenge**: False positives in content filtering (it blocked something innocent)
**Solution**: categorize severity - block critical categories, warn for others

**Challenge**: Sanitization vs blocking debate
**Solution**: combined approach - block dangerous patterns entirely but sanitize less severe ones

## Testing Strategy (trust the process)

- unit tests for each class in isolation
- integration tests in demo showing pipeline in action
- edge cases (empty input, maximum length, boundary conditions in rate limiting)

## Time Spent (real ones know)

- Planning: 15 min (brainstorming)
- InputValidator: 20 min (cooking)
- RateLimiter: 20 min (cooking)
- EthicalGuard: 25 min (cooking)
- Integration/Demo: 20 min (putting it together)
- Testing: 20 min (debugging)
- Documentation: 20 min (writing)
- Bug fixes: 15 min (smh)

**Total: ~2.5 hours of grinding with AI assistance**

## Final Thoughts (fr fr)

this assignment was giving anxiety at first but the AI really came through. the security module actually works and i learned a lot about input validation, rate limiting, and content filtering. gonna make sure my API keys stay in .env and never get leaked. W in the chat for completing the assignment. now let me submit this and touch grass 🌿

---

## Vocabulary Guide for the Non-Gen Z (iykyk)

- **bet** - okay, agreed
- **no cap** - for real, not lying
- **fr / fr fr** - for real
- **period** - that's final, end of discussion
- **slay** - did really well, impressive
- **W** - win
- **L** - loss
- **cook** - to do something well, create something good
- **sus** - suspicious
- **lowkey** - kind of, moderately
- **highkey** - very, definitely
- **giving** - evoking a certain vibe
- **bruh** - expression of frustration or disbelief
- **say less** - i understand, don't need to explain further
- **ngl** - not gonna lie
- **period** - that's it, that's final
- **iykyk** - if you know you know
- **smh** - shaking my head
- **💀** - dying of laughter or frustration
- **💅** - sassy energy
- **🔥** - excellent, amazing
- **👀** - watching closely, suspicious