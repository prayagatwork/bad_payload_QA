from sentinel.infra.parser import parse_openapi
from sentinel.infra.runner import send_request
from sentinel.core.payload_generator import generate_payload
from sentinel.core.evaluator import evaluate
from sentinel.core.reporter import generate_report
import sentinel.core.attacks as attack
from sentinel.core.agent import generate_or_load_attack_suite

LLM_VARIANTS_PER_ATTACK = 3

results = []

# 1. Load API contract
API_URL = "https://petstore.swagger.io/v2/pet"

contract = parse_openapi(
    "data/real_apis/petstore_swagger.json",
    endpoint="/pet",
    method="post"
)


attack_list = [
    attack.HAPPY_PATH,
    attack.MISSING_REQUIRED,
    attack.TYPE_VIOLATION,
    attack.SEMANTIC_VIOLATION,
    attack.SECURITY_ATTACK
]

# 2. Generate LLM cases ONCE (cached)
print("\n[LLM] Generating full attack suite (ONE TIME)...")

llm_cases_by_attack = generate_or_load_attack_suite(
    attack_list=attack_list,
    contract=contract,
    num_variants=LLM_VARIANTS_PER_ATTACK
)

print("[LLM] Generation complete.\n")

# 3. Rule-based tests
for attack_type in attack_list:
    payload = generate_payload(attack_type, contract)
    obs = send_request(API_URL, payload)
    res = evaluate(attack_type, obs, contract)

    results.append({
        "source": "RULE",
        "attack_type": attack_type,
        "verdict": res["verdict"],
        "severity": res["severity"],
        "reason": res["reason"],
        "status_code": obs["status"],
        "payload": payload
    })

# 4. LLM-based tests (NO API CALLS HERE)
for attack_type, cases in llm_cases_by_attack.items():
    for case in cases:
        obs = send_request(API_URL, case.payload)
        res = evaluate(case.attack_type, obs, contract)

        results.append({
            "source": "LLM",
            "attack_type": case.attack_type,
            "verdict": res["verdict"],
            "severity": res["severity"],
            "reason": res["reason"],
            "status_code": obs["status"],
            "payload": case.payload
        })

# 5. Report
report_path = generate_report(results)
print(f"\n Report generated at: {report_path}")
