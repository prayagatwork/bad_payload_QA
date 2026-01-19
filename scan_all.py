import argparse
import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor

# Reuse existing logic
from sentinel.infra.parser import parse_openapi, get_all_endpoints, OpenAPIParserError
from sentinel.infra.runner import send_request
from sentinel.core.payload_generator import generate_payload
from sentinel.core.evaluator import evaluate
from sentinel.core.reporter import generate_report
import sentinel.core.attacks as attack

def run_single_scan(target_url, spec_path, endpoint, method):
    results = []
    
    print(f"  > Scanning [{method.upper()}] {endpoint}...")
    
    try:
        contract = parse_openapi(spec_path, endpoint, method)
    except OpenAPIParserError as e:
        print(f"    [SKIP] Could not parse contract: {e}")
        return []

    attack_list = [
        attack.HAPPY_PATH,
        attack.MISSING_REQUIRED,
        attack.TYPE_VIOLATION,
        attack.SEMANTIC_VIOLATION,
        attack.SECURITY_ATTACK
    ]

    # Rule-based tests only for the CLI bulk runner for speed/reliability
    # (LLM can be added later as an optional flag)
    for attack_type in attack_list:
        try:
            payload = generate_payload(attack_type, contract)
            
            # Construct full URL
            # Handle potential double slashes if base_url ends with / and endpoint starts with /
            full_url = f"{target_url.rstrip('/')}/{endpoint.lstrip('/')}"
            
            obs = send_request(full_url, payload)
            res = evaluate(attack_type, obs, contract)

            results.append({
                "endpoint": endpoint,
                "method": method.upper(),
                "source": "RULE",
                "attack_type": attack_type,
                "verdict": res["verdict"],
                "severity": res["severity"],
                "reason": res["reason"],
                "status_code": obs["status"],
                "latency": obs["latency_ms"],
                "payload": payload
            })
        except Exception as e:
            print(f"    [ERR] Error during {attack_type}: {e}")

    return results

def main():
    parser = argparse.ArgumentParser(description="Sentinel: Industry-Grade API Security Scanner")
    parser.add_argument("--spec", required=True, help="Path to OpenAPI/Swagger JSON file")
    parser.add_argument("--url", required=True, help="Base URL of the target API (e.g., https://api.example.com)")
    
    args = parser.parse_args()
    
    print(f"[*] Loading spec: {args.spec}")
    try:
        targets = get_all_endpoints(args.spec)
    except Exception as e:
        print(f"[!] Failed to load spec: {e}")
        sys.exit(1)

    print(f"[*] Found {len(targets)} candidate endpoints (POST/PUT/PATCH).")
    
    all_results = []
    
    # Run sequentially for now to be safe, but this is easily parallelizable
    for endpoint, method in targets:
        print(f"[*] Target: {method.upper()} {endpoint}")
        scan_results = run_single_scan(args.url, args.spec, endpoint, method)
        all_results.extend(scan_results)
        
    if not all_results:
        print("[!] No tests were executed. Check your spec or API availability.")
        sys.exit(0)
        
    print("\n[*] Generating Report...")
    report_path = generate_report(all_results)
    
    failed_count = len([r for r in all_results if r["verdict"] == "FAIL"])
    print(f"\n[=] SCAN COMPLETE")
    print(f"    Total Tests: {len(all_results)}")
    print(f"    Failures:    {failed_count}")
    print(f"    Report:      {report_path}\n")

if __name__ == "__main__":
    main()
