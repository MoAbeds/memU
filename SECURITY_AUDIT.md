# Security Audit Report - memU

**Date**: 2026-02-12
**Scope**: Full codebase penetration testing and vulnerability assessment
**Codebase**: memU v1.4.0 - AI Memory and Conversation Management Framework

---

## Executive Summary

A comprehensive security audit was performed on the memU codebase covering injection vulnerabilities, backdoor detection, secrets scanning, authentication/authorization, SSRF, dependency analysis, race conditions, and configuration security.

**Overall Assessment**: The core library (`src/memu/`) follows good security practices. The example FastAPI application (`examples/sealos-assistant/`) has several critical issues that must be addressed before production deployment. **No backdoors or malicious code patterns were found.**

---

## Findings Summary

| Severity | Count | Description |
|----------|-------|-------------|
| CRITICAL | 3 | No auth, wildcard CORS, SSRF in blob fetch |
| HIGH | 4 | No rate limiting, race conditions, insecure API key defaults |
| MEDIUM | 7 | Input validation gaps, error disclosure, debug mode, temp files |
| LOW | 2 | Query param in filename, debug logging |
| INFO | 0 | - |

---

## CRITICAL Findings

### C-1: No Authentication on API Endpoints

**File**: `examples/sealos-assistant/main.py:130-276`

All FastAPI endpoints are completely unauthenticated:
- `GET /` - Service info
- `GET /health` - Health check
- `POST /chat` - Chat with memory (triggers LLM calls)
- `POST /memorize` - Store arbitrary content
- `GET /recall` - Read all stored memories

**Impact**: Anyone can read/write memories, execute LLM calls, and exhaust API tokens.

**Recommendation**: Add authentication via `fastapi.security.HTTPBearer` or API key header validation with `Depends()`.

---

### C-2: Insecure CORS Configuration

**File**: `examples/sealos-assistant/main.py:91-97`

```python
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)
```

**Impact**: Any website can make authenticated cross-origin requests to this API. Combined with C-1, this enables full cross-site memory exfiltration.

**Recommendation**: Restrict `allow_origins` to specific trusted domains.

---

### C-3: SSRF in Blob Fetch

**File**: `src/memu/blob/local_fs.py:57-80`

The `fetch()` method accepts arbitrary URLs with no scheme or host validation:

```python
async def fetch(self, url: str, modality: str) -> tuple[str, str | None]:
    p = pathlib.Path(url)
    if p.exists():
        dst = self.base / p.name
        shutil.copyfile(p, dst)
    # ...
    async with httpx.AsyncClient(timeout=60) as client:
        r = await client.get(url)  # No URL validation
```

**Impact**: Attacker can:
- Read local files via path input
- Scan internal network via `http://169.254.169.254/` (cloud metadata)
- Access internal services via `http://localhost:<port>/`

**Recommendation**: Validate URL scheme (HTTPS only), block private/internal IP ranges, implement domain allowlist.

---

## HIGH Findings

### H-1: No Rate Limiting

**File**: All endpoints in `examples/sealos-assistant/main.py`

No rate limiting mechanism exists anywhere in the codebase.

**Impact**: Denial of Service, LLM token exhaustion, mass data exfiltration.

**Recommendation**: Add rate limiting via SlowAPI or custom middleware.

---

### H-2: Race Condition on Shared State

**File**: `src/memu/app/service.py:75-85`

```python
self._context = Context(categories_ready=not bool(self.category_configs))
self._llm_clients: dict[str, Any] = {}
```

No `asyncio.Lock` protects `_context` or `_llm_clients`. Multiple concurrent requests can trigger duplicate category initialization or inconsistent client state.

**Recommendation**: Add `asyncio.Lock` for shared mutable state.

---

### H-3: Unprotected asyncio.gather

**Files**: `src/memu/app/crud.py:661`, `src/memu/app/patch.py:414`

```python
patches = await asyncio.gather(*tasks)  # No return_exceptions=True
```

A single task failure crashes the entire gather operation.

**Recommendation**: Use `return_exceptions=True` and handle individual failures.

---

### H-4: API Key Defaults Are String Literals

**File**: `src/memu/app/settings.py:108,134-135`

```python
api_key: str = Field(default="OPENAI_API_KEY")  # Literal string, not env var
```

If environment variable loading fails, the literal string `"OPENAI_API_KEY"` is sent as the Bearer token instead of raising an error.

**Recommendation**: Default to `None` and fail explicitly if no valid key is provided.

---

## MEDIUM Findings

### M-1: No Input Length Constraints

**File**: `examples/sealos-assistant/main.py:101-115`

```python
class ChatRequest(BaseModel):
    message: str          # No max_length
    user_id: str = "default"  # No validation
```

**Impact**: Arbitrarily large payloads can cause memory exhaustion or LLM token abuse.

**Recommendation**: Add `Field(max_length=...)` constraints.

---

### M-2: Unbounded Query Limit

**File**: `examples/sealos-assistant/main.py:250`

```python
async def recall(query: str, limit: int = 5):  # No max bound
```

**Recommendation**: Add `limit: int = Field(default=5, ge=1, le=100)`.

---

### M-3: Exception Details Exposed to Clients

**File**: `examples/sealos-assistant/main.py:216,246,276`

```python
raise HTTPException(status_code=500, detail=f"Chat failed: {e!s}")
```

**Impact**: Internal error messages (stack traces, file paths, config details) leaked to attackers.

**Recommendation**: Log full exception server-side, return generic error to client.

---

### M-4: Debug Mode in Server Config

**File**: `examples/sealos-assistant/main.py:286`

```python
uvicorn.run("main:app", host=host, port=port, reload=True)
```

**Impact**: Hot-reload mode in production can expose file system changes and debug info.

**Recommendation**: Set `reload=False` for production, use environment variable toggle.

---

### M-5: Binds to 0.0.0.0 by Default

**File**: `examples/sealos-assistant/main.py:282`

```python
host = os.getenv("HOST", "0.0.0.0")
```

**Recommendation**: Default to `127.0.0.1` for local-only access.

---

### M-6: Predictable Temp File Usage

**File**: `examples/sealos-assistant/main.py:194-207`

Uses `tempfile.NamedTemporaryFile(delete=False)` with a window between creation and use.

**Recommendation**: Use context manager with `delete=True` or `TemporaryDirectory`.

---

### M-7: Weak User Isolation

**File**: `examples/sealos-assistant/main.py:101-126`

All request models default `user_id` to `"default"`. No verification that the requesting user owns the data.

**Recommendation**: Require `user_id`, tie to authenticated identity.

---

## LOW Findings

### L-1: Query Params Used in Filename

**File**: `src/memu/blob/local_fs.py:36-40`

URL query parameters (`type`, `id`) are used directly in generated filenames without sanitization.

**Recommendation**: Sanitize to alphanumeric characters only.

---

### L-2: Sensitive Data in Debug Logs

**Files**: `src/memu/embedding/http_client.py:63`, `src/memu/llm/http_client.py:132`

```python
logger.debug("HTTP embedding response: %s", data)
```

**Recommendation**: Truncate or redact sensitive fields in log output.

---

## Positive Security Findings

The following areas demonstrate good security practices:

| Area | Details |
|------|---------|
| **XXE Protection** | Uses `defusedxml` for all XML parsing (`src/memu/app/memorize.py:12`) |
| **SQL Injection** | All queries use SQLModel/SQLAlchemy ORM with parameterized queries |
| **Command Injection** | Subprocess calls whitelist executables (ffmpeg/ffprobe only) and reject flag injection (`src/memu/utils/video.py:254-271`) |
| **No Backdoors** | No obfuscated code, hidden endpoints, reverse shells, or data exfiltration patterns found |
| **No Hardcoded Secrets** | All credentials sourced from environment variables |
| **Dependency Quality** | All dependencies are legitimate, well-maintained projects |
| **Path Traversal** | `local_fs.py` uses `pathlib.Path.resolve()` with directory containment checks |
| **Code Quality** | Strict mypy, ruff linting (including bandit security checks), pre-commit hooks |

---

## Recommendations Priority

### Immediate (before any deployment)
1. Add authentication to all API endpoints
2. Fix CORS to specific origins
3. Add SSRF protection with URL validation and IP blocklists
4. Implement rate limiting

### Short-term
5. Add `asyncio.Lock` for shared state in `service.py`
6. Add input validation constraints (max_length, bounded limit)
7. Remove error details from HTTP responses
8. Fix API key defaults to fail explicitly

### Medium-term
9. Redact sensitive data from debug logs
10. Change default host binding to `127.0.0.1`
11. Remove `reload=True` from production config
12. Add request ID tracing for audit trails
