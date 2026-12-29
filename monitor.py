"""Read-only checks after governance verification. Each row has a sample and an audit time."""
import argparse
from datetime import datetime, timezone
import json
import os
import time

from support import BUILD, STATE, guard, k, require, report


def assess(rule, namespace, policies, approved, now):
    status = rule["status"]
    stamp = datetime.fromisoformat(status["auditTimestamp"].replace("Z", "+00:00"))
    labels = namespace["metadata"]["labels"]
    names = {p["metadata"]["name"] for p in policies["items"]}
    scope = rule["spec"]["match"]
    checks = {
        "current_audit": 0 <= (now - stamp).total_seconds() <= 90,
        "clean_audit": status.get("totalViolations") == 0,
        "pinned_release": rule["spec"]["parameters"]["approved"] == approved,
        "enforcing": rule["spec"].get("enforcementAction") == "deny",
        "scope": scope.get("namespaces") == ["ledger"] and any(
            "Pod" in item["kinds"] and "" in item["apiGroups"] for item in scope.get("kinds", [])),
        "restricted": labels.get("pod-security.kubernetes.io/enforce") == "restricted" and
                      labels.get("pod-security.kubernetes.io/enforce-version") == "v1.35",
        "policy_inventory": names == {"deny-all", "approved-egress", "backend-ingress"},
    }
    return {"observed": now.isoformat(), "audited": stamp.isoformat(),
            "violations": status.get("totalViolations"), "failed": sorted(k for k, v in checks.items() if not v)}


def sample():
    def read(*args):
        return json.loads(k("get", *args, "-o", "json").stdout)

    from governance import CONSTRAINT
    return assess(read(CONSTRAINT, "verified-release"),
                  read("namespace", "ledger"), read("networkpolicies", "-n", "ledger"),
                  (STATE / "approved").read_text().strip(), datetime.now(timezone.utc))


def monitor(samples, interval):
    guard()
    require((STATE / "profile").read_text().strip() == "governance", "Use the governance lab")
    file = BUILD / "compliance.jsonl"
    index = 0
    while samples == 0 or index < samples:
        row = sample()
        serialized = json.dumps(row, sort_keys=True)
        with file.open("a") as out:
            out.write(serialized + "\n")
        print(serialized, flush=True)
        require(not row["failed"], "Review drift in build/compliance.jsonl")
        index += 1
        if samples == 0 or index < samples:
            time.sleep(interval)
    report("Compliance snapshot", f"{index} samples within freshness, enforcement and inventory limits")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--samples", type=int, default=1, help="zero polls until stopped or drift is observed")
    p.add_argument("--interval", type=int, default=30)
    args = p.parse_args()
    if args.samples < 0 or args.interval < 5:
        p.error("samples must be non-negative and interval at least 5 seconds")
    os.umask(0o077)
    monitor(args.samples, args.interval)
