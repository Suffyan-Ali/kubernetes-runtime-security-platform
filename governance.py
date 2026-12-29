"""Gatekeeper admission, audit remediation and narrowly scoped incident response."""
from datetime import datetime, timezone
import json
import re
import yaml

from support import (STATE, RULES, access, audit_preflight, benchmark, cluster, create,
                     detect, guard, k, ready, report, require, wait)
from workload import pod

CONSTRAINT = "ledgerrelease.constraints.gatekeeper.sh"
ACTOR = "system:serviceaccount:ledger:responder"


def trusted(ref):
    require(re.fullmatch(r"localhost:[0-9]+/ledger/api@sha256:[0-9a-f]{64}", ref), "Unexpected release")
    return ref


def get(resource, name):
    return json.loads(k("-n", "ledger", "get", resource, name, "-o", "json").stdout)


def patch(name, operations, responder=False):
    who = ["--as=" + ACTOR] if responder else []
    k(*who, "-n", "ledger", "patch", "pod", name, "--type=json", "-p", json.dumps(operations))


def change(obj, path, value):
    return [{"op": "test", "path": "/metadata/uid", "value": obj["metadata"]["uid"]},
            {"op": "test", "path": "/metadata/resourceVersion", "value": obj["metadata"]["resourceVersion"]},
            {"op": "add", "path": "/metadata/labels/" + path, "value": value}]


def authorize_response(event, alert, target, now):
    # Only a bound, current Pod identity and a correlated detector event can trigger the action.
    user, ref = event["user"], event["objectRef"]
    meta = target["metadata"]
    stamp = datetime.fromisoformat(event["stageTimestamp"].replace("Z", "+00:00"))
    require(0 <= (now - stamp).total_seconds() <= 120, "Stale or future event")
    require(event["stage"] == "ResponseComplete" and event["verb"] == "get"
            and event["responseStatus"]["code"] == 403 and event["level"] == "Metadata", "Wrong event")
    require((ref["namespace"], ref["resource"], ref["name"]) == ("ledger", "secrets", "sentinel"),
            "Unexpected target")
    require(user["username"] == "system:serviceaccount:ledger:observer"
            and user.get("extra", {}).get("authentication.kubernetes.io/pod-uid") == [meta["uid"]],
            "Unbound or stale Pod identity")
    require(meta["namespace"] == "ledger" and meta["name"] == "observer"
            and target["spec"]["serviceAccountName"] == "observer"
            and meta["labels"].get("access") == "open", "Outside containment scope")
    require(alert["rule"] == "Ledger secret access denied" and event["auditID"]
            and alert["output_fields"]["ka.auditid"] == event["auditID"], "Uncorrelated detector alert")
    return change(target, "access", "contained")


def reject(obj, phrase):
    p = k("create", "-f", "-", "--dry-run=server", body=json.dumps(obj), check=False)
    return p.returncode != 0 and phrase in p.stderr


def admission(ref):
    # Seed harmless label drift before installing the constraint. Admit no new violation.
    drift = pod("drift", ref)
    del drift["metadata"]["labels"]["owner"]
    create(drift)
    ready("ledger", "drift")
    k("apply", "-f", RULES / "contract.yaml")
    # Gatekeeper derives the CRD resource from the lowercase kind without pluralizing it.
    wait("Gatekeeper template", lambda: k("get", "crd", CONSTRAINT,
                                            check=False).returncode == 0, 90)
    k("wait", "crd/" + CONSTRAINT, "--for=condition=Established", "--timeout=60s")
    rule = yaml.safe_load((RULES / "constraint.yaml").read_text())
    rule["spec"]["parameters"]["approved"] = trusted(ref)
    create(rule)
    sample = pod("test", ref)
    del sample["metadata"]["labels"]["owner"]
    print("Gatekeeper template established and constraint submitted", flush=True)
    wait("owner rejection", lambda: reject(sample, "ledger: owner"), 90)
    k("create", "--dry-run=server", "-f", "-", body=json.dumps(pod("test", ref)))
    for case, reason in (("image", "image outside"), ("filesystem", "read-only root"),
                         ("token", "disable token"), ("limits", "CPU limit"), ("init", "image outside"),
                         ("pss", "violates PodSecurity")):
        obj = pod("test", ref)
        container = obj["spec"]["containers"][0]
        if case == "image":
            container["image"] = "example.invalid/untrusted:latest"
        if case == "filesystem":
            container["securityContext"]["readOnlyRootFilesystem"] = False
        if case == "token":
            obj["spec"]["automountServiceAccountToken"] = True
        if case == "limits":
            del container["resources"]["limits"]["cpu"]
        if case == "init":
            obj["spec"]["initContainers"] = [dict(container, name="init", image="example.invalid/init:v1")]
        if case == "pss":
            container["securityContext"]["allowPrivilegeEscalation"] = True
        require(reject(obj, reason), "Unexpected admission outcome for " + case)
    report("Admission", "Compliant Pod accepted, six Gatekeeper cases and one Restricted Pod Security case denied")

    def audit():
        return get(CONSTRAINT, "verified-release").get("status", {})

    def hit():
        s = audit()
        return s.get("auditTimestamp") if any(
            v.get("name") == "drift" and v.get("namespace") == "ledger" and "ledger: owner" in v["message"]
            for v in s.get("violations", [])) else None

    stamp = wait("audit discovering missing owner", hit, 150)
    print("Audit observed the existing owner violation", flush=True)
    current = get("pod", "drift")
    require(current["spec"]["containers"][0]["image"] == ref
            and "owner" not in current["metadata"]["labels"], "Drift fixture changed")
    patch("drift", change(current, "owner", "platform"))
    wait("clean audit after repair", lambda: (lambda s: s.get("auditTimestamp", "") > stamp and
         s.get("totalViolations") == 0)(audit()), 150)
    report("Gatekeeper audit", "Missing owner observed and repaired, later audit showed zero violations")


def containment(endpoint):
    ip = get("pod", "backend")["status"]["podIP"]

    def probe(client):
        return k("-n", "ledger", "exec", client, "-c", "service", "--", "/ledger",
                 "probe", "http://" + ip + ":8080/balance").stdout.strip()

    wait("baseline", lambda: probe("observer") == probe("partner") == "200")
    ids = access(endpoint)
    event, alert = detect(cluster() + "-control-plane", ids)
    obj = get("pod", "observer")
    actions = authorize_response(event, alert, obj, datetime.now(timezone.utc))
    uid = obj["metadata"]["uid"]
    patch("observer", actions, responder=True)
    try:
        wait("quarantine taking effect", lambda: probe("observer") == "timeout")
        require(probe("partner") == "200", "Control client lost service")
        report("Calico containment", "Observer blocked, independent partner stayed available")
    finally:
        subject = get("pod", "observer")
        require(subject["metadata"]["uid"] == uid and subject["metadata"]["labels"]["access"] == "contained",
                "Target changed, review before restoration")
        patch("observer", change(subject, "access", "open"), responder=True)
    wait("restored access", lambda: probe("observer") == "200")
    report("Recovery", "Same Pod regained access after controlled release")


def run_governance():
    endpoint = guard()
    audit_preflight()
    ref = trusted((STATE / "approved").read_text())
    report("Image promotion", "Trivy passed, SBOM generated, Cosign accepted release key and rejected unrelated key")
    k("apply", "-f", RULES / "isolation.yaml")
    admission(ref)
    for name in ("backend", "observer", "partner"):
        create(pod(name, ref))
    for name in ("backend", "observer", "partner"):
        ready("ledger", name)
    containment(endpoint)
    benchmark(cluster() + "-control-plane")
    from monitor import monitor
    monitor(1, 30)
