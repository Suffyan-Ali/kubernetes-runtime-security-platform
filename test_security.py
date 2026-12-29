from copy import deepcopy
from datetime import datetime, timezone, timedelta
import json
from pathlib import Path
import tempfile
import unittest
import yaml

from calico import calico
from governance import authorize_response, trusted
from support import benchmark_counts, falco, RULES
from workload import pod

IMAGE = "localhost:5500/ledger/api@sha256:" + "1"*64


def fixture():
    now = datetime.now(timezone.utc)
    event = {"kind": "Event", "apiVersion": "audit.k8s.io/v1", "level": "Metadata", "verb": "get",
             "auditID": "4f035abb-e463-47fa-9d98-a07437712100", "stage": "ResponseComplete",
             "user": {"username": "system:serviceaccount:ledger:observer",
                      "extra": {"authentication.kubernetes.io/pod-uid": ["uid1"]}},
             "requestURI": "/api/v1/namespaces/ledger/secrets/sentinel",
             "objectRef": {"namespace": "ledger", "name": "sentinel", "resource": "secrets"},
             "sourceIPs": ["127.0.0.1"], "responseStatus": {"code": 403},
             "requestReceivedTimestamp": now.isoformat().replace("+00:00", "Z"),
             "stageTimestamp": now.isoformat().replace("+00:00", "Z")}
    target = pod("observer", IMAGE)
    target["metadata"].update(uid="uid1", resourceVersion="7")
    alert = {"rule": "Ledger secret access denied", "output_fields": {"ka.auditid": event["auditID"]}}
    return event, alert, target, now


class Controls(unittest.TestCase):
    def test_detector(self):
        denied, _, _, _ = fixture()
        allowed = deepcopy(denied)
        allowed["responseStatus"]["code"] = 200
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "audit.jsonl"
            path.write_text(json.dumps(allowed) + "\n" + json.dumps(denied) + "\n")
            alerts = falco(path)
            self.assertEqual(len(alerts), 1)
            self.assertEqual(alerts[0]["output_fields"]["ka.auditid"], denied["auditID"])

    def test_response_preconditions(self):
        actions = authorize_response(*fixture())
        self.assertEqual([x["op"] for x in actions], ["test", "test", "add"])
        self.assertEqual(actions[-1]["value"], "contained")

    def test_reject_stale_identity_and_events(self):
        for key in ("replacement", "old", "future", "wrong-object", "wrong-rule", "allowed", "unbound", "other-id"):
            e, a, obj, now = fixture()
            if key == "replacement":
                obj["metadata"]["uid"] = "uid2"
            elif key == "old":
                now += timedelta(seconds=121)
            elif key == "future":
                now -= timedelta(seconds=1)
            elif key == "wrong-object":
                e["objectRef"]["name"] = "unrelated"
            elif key == "wrong-rule":
                a["rule"] = "different"
            elif key == "allowed":
                e["responseStatus"]["code"] = 200
            elif key == "unbound":
                del e["user"]["extra"]
            else:
                a["output_fields"]["ka.auditid"] = "mismatch"
            with self.subTest(key=key), self.assertRaises(RuntimeError):
                authorize_response(e, a, obj, now)

    def test_signer_reference(self):
        self.assertEqual(trusted(IMAGE), IMAGE)
        for value in ("latest", "localhost:5000/ledger/api:latest", IMAGE + "a", IMAGE.replace("ledger", "other")):
            with self.assertRaises(RuntimeError):
                trusted(value)

    def test_assessment(self):
        groups = [{"node_type": n, "tests": [{"results": [{"status": "FAIL"}]}]}
                  for n in ("node", "master", "etcd")]
        self.assertEqual(benchmark_counts(json.dumps({"Controls": groups}))["FAIL"], 3)
        with self.assertRaises(RuntimeError):
            benchmark_counts(json.dumps({"Controls": groups[1:]}))

    def test_supply_integrity(self):
        with self.assertRaises(RuntimeError):
            calico(b"tampered", "10.244.0.0/16")

    def test_privileges(self):
        for name in ("backend", "observer", "partner"):
            spec = pod(name, IMAGE)["spec"]
            self.assertFalse(spec["automountServiceAccountToken"])
            c = spec["containers"][0]["securityContext"]
            self.assertTrue(c["readOnlyRootFilesystem"])
            self.assertEqual(c["capabilities"]["drop"], ["ALL"])
        for file in RULES.glob("*.yaml"):
            for doc in yaml.safe_load_all(file.read_text()):
                self.assertIsInstance(doc, (list, dict))

    def test_cloud_defaults(self):
        template = yaml.safe_load((RULES / "edge.yaml").read_text())
        self.assertEqual(template["Parameters"]["Enforcement"]["Default"], "Count")
        rules = template["Resources"]["LedgerAcl"]["Properties"]["Rules"]
        self.assertEqual(len(rules), 2)
        self.assertTrue(all(not r["VisibilityConfig"]["SampledRequestsEnabled"] for r in rules))

    def test_monitor(self):
        from monitor import assess
        now = datetime.now(timezone.utc)
        rule = yaml.safe_load((RULES / "constraint.yaml").read_text())
        rule["spec"]["parameters"]["approved"] = IMAGE
        rule["status"] = {"auditTimestamp": now.isoformat(), "totalViolations": 0}
        ns = next(yaml.safe_load_all((RULES / "access.yaml").read_text()))
        policies = {"items": [x for x in yaml.safe_load_all((RULES / "isolation.yaml").read_text())
                              if x["kind"] == "NetworkPolicy"]}
        self.assertEqual(assess(rule, ns, policies, IMAGE, now)["failed"], [])
        rule["status"]["totalViolations"] = 1
        rule["spec"]["enforcementAction"] = "dryrun"
        policies["items"].pop()
        ns["metadata"]["labels"].clear()
        result = assess(rule, ns, policies, "other", now + timedelta(seconds=91))
        self.assertEqual(result["failed"], ["clean_audit", "current_audit", "enforcing",
                                             "pinned_release", "policy_inventory", "restricted"])

    def test_gatekeeper_resource_name(self):
        template = yaml.safe_load((RULES / "contract.yaml").read_text())
        kind = template["spec"]["crd"]["spec"]["names"]["kind"]
        rule = yaml.safe_load((RULES / "constraint.yaml").read_text())
        self.assertEqual(rule["kind"], kind)
        self.assertEqual(template["metadata"]["name"], kind.lower())
        from governance import CONSTRAINT
        self.assertEqual(CONSTRAINT, kind.lower() + ".constraints.gatekeeper.sh")

    def test_review_identifiers_only(self):
        from support import finding_ids
        data = {"Controls": [{"tests": [{"results": [
            {"status": "FAIL", "test_number": "1.2.1", "test_desc": "private detail"},
            {"status": "WARN", "test_number": "4.2.9"}]}]}]}
        self.assertEqual(finding_ids(json.dumps(data), "FAIL"), "1.2.1")
        self.assertEqual(finding_ids(json.dumps(data), "WARN"), "4.2.9")
        data["Controls"][0]["tests"][0]["results"][0]["test_number"] = "free text"
        with self.assertRaises(RuntimeError):
            finding_ids(json.dumps(data), "FAIL")
