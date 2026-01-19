
# SENTINEL — AI-Assisted API Security Testing Engine

Sentinel is an automated API security testing engine that generates and executes negative/edge-case requests from an OpenAPI/Swagger contract and produces a structured report aligned to contract expectations.

## Why This Project Exists

Teams often rely on OpenAPI contracts, schema validation, and a small set of integration tests to gain confidence in API correctness. In practice, many security-relevant failures happen in the gaps:

- Inputs that are technically “valid JSON” but semantically invalid
- Missing required fields that are silently defaulted
- Enum/range constraints that are documented but not enforced
- Error handling that returns success codes for malformed or hostile inputs

Sentinel exists to continuously exercise those gaps in a repeatable way. It does not replace manual security testing, threat modeling, or code review; it is a focused engine for contract-aware, automated API probing.

## What Sentinel Actually Does

End-to-end pipeline (as implemented in `main.py`):

1. Load an API contract (OpenAPI/Swagger JSON)
2. Select an endpoint + HTTP method to test
3. Generate test payloads using two strategies:
   - Deterministic rule-based payloads
   - LLM-generated variants (generated once, cached to disk)
4. Execute HTTP requests against a real running API
5. Observe responses (status code + body)
6. Evaluate the observation against contract expectations and security heuristics
7. Write a human-readable report for engineers (not a dashboard)

## Architecture Overview

Sentinel is organized as a small pipeline with explicit responsibilities:

- **Contract parsing** (`sentinel/infra/parser.py`): loads OpenAPI/Swagger and extracts a simplified contract for a single endpoint/method.
- **Payload generation** (`sentinel/core/payload_generator.py`): produces deterministic payloads for known attack categories.
- **LLM agent (cached)** (`sentinel/core/agent.py`): generates multiple variants per attack type once, writes them to disk, and reuses them on future runs.
- **HTTP runner** (`sentinel/infra/runner.py`): sends requests to the target API and captures observations.
- **Evaluation** (`sentinel/core/evaluator.py`): converts observations into a verdict, severity, and reason.
- **Reporting** (`sentinel/core/reporter.py` + `sentinel/utils/report.py`): aggregates results and writes a structured report.

This separation is intentional: you can swap the target API and contract without modifying the agent, generator, or evaluator logic.

## Attack Categories Explained

Sentinel currently tests the following categories:

| Category | What it probes | Example failure signal |
|---|---|---|
| Happy Path | Baseline expected request works | Unexpected 4xx/5xx for a valid payload |
| Missing Required Fields | Required validation and error handling | 200/201 for requests missing required fields |
| Type Violations | Type enforcement (string vs int, array vs object) | Success response for obviously wrong types |
| Semantic Violations | Domain constraints beyond types (enums, ranges, formats) | Invalid enum accepted; impossible values accepted |
| Security Payloads | Handling of hostile strings (SQLi/XSS/path traversal patterns) | HTTP 200 with echo/acceptance behavior |

## Rule-Based vs LLM-Generated Testing

Both strategies are used because they cover different failure modes:

| Strategy | Strengths | Trade-offs |
|---|---|---|
| Rule-Based (Deterministic) | Repeatable, easy to reason about, good baseline for regression | Limited creativity; may miss unusual edge cases |
| LLM-Generated (Agentic) | Produces diverse variants per attack type; often surfaces surprising edge cases | Requires an LLM key for generation; output must be treated as untrusted input |

LLM-generated test cases are **generated once and cached to disk** (rate-limit safe). Subsequent runs reuse the cached suite without additional LLM calls.

## Real Findings from Petstore

Sentinel was exercised against the public Swagger Petstore API (demo environment). Observed findings included:

- Missing required fields being accepted
- Invalid enum values being accepted
- Type mismatches not always rejected
- Security payload patterns (SQLi, XSS, path traversal) being accepted with HTTP 200

Interpretation (what this means and what it does not):

- These behaviors demonstrate that **an OpenAPI contract alone does not guarantee enforcement**.
- Some “accepted” inputs may be tolerated by design in demo APIs, but the pattern is important: many systems return success for inputs that should be rejected or sanitized.
- Sentinel is valuable here because it turns these gaps into **repeatable, contract-aware test cases**.

## Why FAILURES are a SUCCESS signal

Sentinel intentionally highlights failures because they are the actionable outcomes:

- A **FAIL** means the API accepted, mishandled, or ambiguously handled an input that violates the contract or a basic security expectation.
- This is a success signal for the tool because it found a concrete validation/security gap.

You should expect some failures when pointing Sentinel at real APIs—especially those without strict request validation.

## How to Test Your Own API

You only need to change two values in `main.py`:

1) **Change the OpenAPI spec path** (the file path passed into `parse_openapi(...)`)

```python
contract = parse_openapi(
	"data/real_apis/petstore_swagger.json",
	endpoint="/pet",
	method="post",
)
```

2) **Change `API_URL`** (the full URL for the selected endpoint)

```python
API_URL = "https://petstore.swagger.io/v2/pet"
```

That’s it.

- No need to touch `sentinel/core/agent.py` or any core logic.
- Keep `endpoint` and `method` consistent with the OpenAPI spec and `API_URL`.

### Setup

```bash
python -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### LLM configuration (optional)

LLM generation is used to create additional variants and is cached to disk. If you want to enable generation:

1. Create a `.env` file
2. Set:

```bash
OPENAI_API_KEY=your_key_here
```

If you do not want LLM generation, use the existing cached suite (or remove the LLM step from `main.py`).

### Run

```bash
python main.py
```

## Report Output Explained

Sentinel writes a structured report under `reports/`.

Each finding is recorded with fields intended to support triage:

- **source**: `RULE` or `LLM`
- **attack_type**: category name (happy path, missing required, etc.)
- **verdict**: pass/fail-style outcome
- **severity**: relative severity assigned by the evaluator
- **reason**: concise explanation of why the test was flagged
- **status_code**: HTTP status returned by the target API
- **payload**: the exact request body sent

The report is designed to be readable by engineers reviewing validation and error-handling behavior.

## Sample Report Screenshots

The following screenshots are generated from the included demo run and are provided to make the report format easy to review:

### Summary

![Sentinel report summary](docs/summary.png)

### Critical Findings

![Sentinel critical findings](docs/critical_finding.png)

### Findings Distribution (Pie)

![Sentinel findings pie chart](docs/pie_chart.png)

### Findings by Category (Bar)

![Sentinel findings bar chart](docs/bar_chart.png)

## Limitations

Sentinel is intentionally scoped and has known limitations:

- It targets one endpoint/method per run (as configured in `main.py`).
- Evaluation is heuristic and contract-aware, but not a full vulnerability scanner.
- LLM-generated cases can include malformed or unexpected structures; treat them as untrusted inputs.
- Results depend on the target environment (demo APIs may accept inputs that production systems should reject).
- It does not replace manual security testing, threat modeling, or authenticated/authorization-focused testing.

## Future Improvements

Practical extensions that fit the current architecture:

- Expand multi-endpoint traversal (iterate endpoints/methods from the spec)
- Add auth support (API keys/Bearer tokens) and environment profiles
- Add response-schema validation (not only status-based checks)
- Improve evaluator rules for content-type handling and error taxonomy
- Add replayable test artifacts (export as a collection for CI/CD)

## Who This Project Is For

Sentinel is most useful for:

- Security engineers who want contract-aware, repeatable API probing
- Backend engineers improving request validation and error handling
- Hiring managers evaluating practical security automation and engineering discipline

If you need comprehensive coverage (authZ logic, business logic abuse, complex stateful workflows), use Sentinel as a supplement alongside dedicated security testing and review.

