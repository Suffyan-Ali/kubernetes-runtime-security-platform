"""Run policy, identity, networking and detection checks on a disposable kind cluster."""
from base64 import b64decode
from collections import Counter
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import tempfile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parent
STATE = ROOT / ".state"
BUILD = ROOT / "build"
RULES = ROOT / "controls"
TOOLS = ROOT / ".tools"

def report(name, result):
    print(f"PASS {name} — {result}", flush=True)
    with (BUILD / "results.md").open("a") as out:
        out.write(f"| {name} | {result} |\n")


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def run(*args, body=None, check=True, timeout=240):
    result = subprocess.run(args, capture_output=True, text=True, input=body, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} failed: {result.stderr[-750:]}")
    return result


def kind_config():
    # kind v0.33 selects its kubeadm v1beta3 template for Kubernetes 1.35.
    patch = """kind: ClusterConfiguration
apiVersion: kubeadm.k8s.io/v1beta3
apiServer:
  extraArgs:
    audit-policy-file: /etc/ledger/audit.yaml
    audit-log-path: /var/log/ledger/audit.log
    audit-log-maxsize: "5"
    audit-log-maxbackup: "2"
  extraVolumes:
    - name: audit-policy
      hostPath: /etc/ledger/audit.yaml
      mountPath: /etc/ledger/audit.yaml
      readOnly: true
      pathType: File
    - name: audit-output
      hostPath: /var/log/ledger
      mountPath: /var/log/ledger
      readOnly: false
      pathType: DirectoryOrCreate
"""
    return {"networking": {"disableDefaultCNI": True, "podSubnet": "10.244.0.0/16"}, "kind": "Cluster", "apiVersion": "kind.x-k8s.io/v1alpha4", "nodes": [
        {"role": "control-plane", "kubeadmConfigPatches": [patch], "extraMounts": [
            {"hostPath": str(RULES / "audit.yaml"), "containerPath": "/etc/ledger/audit.yaml",
             "readOnly": True}]}]}


def wait(label, callback, seconds=75):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        result = callback()
        if result:
            return result
        time.sleep(2)
    raise RuntimeError("Timed out: " + label)


def cluster():
    name = (STATE / "name").read_text().strip()
    require(re.fullmatch(r"ledger-[0-9a-f]{12}", name), "bad kind cluster name")
    return name


def k(*args, **kwargs):
    return run("kubectl", "--kubeconfig", STATE / "config", "--context", "kind-" + cluster(),
               *args, **kwargs)


def guard():
    endpoint = k("config", "view", "--minify", "-o", "jsonpath={.clusters[0].cluster.server}").stdout
    require(re.fullmatch(r"https://127\.0\.0\.1:[0-9]+", endpoint), "expected a local kind API server")
    node = cluster() + "-control-plane"
    require(k("get", "nodes", "-o", "name").stdout.strip() == "node/" + node, "unexpected node")
    return endpoint


def create(obj):
    k("create", "-f", "-", body=json.dumps(obj))


def ready(ns, name, limit=180):
    def check():
        status = json.loads(k("-n", ns, "get", "pod", name, "-o", "json").stdout).get("status", {})
        return any(c["type"] == "Ready" and c["status"] == "True" for c in status.get("conditions") or [])
    wait("Ready Pod " + name, check, limit)


def request(ctx, base, path, data=None, token="", expected=(200,), vault=True):
    headers = {"Content-Type": "application/json"}
    if token:
        headers.update({"X-Vault-Token": token} if vault else {"Authorization": "Bearer " + token})
    req = Request(base + path, headers=headers, data=None if data is None else json.dumps(data).encode())
    try:
        res = urlopen(req, context=ctx, timeout=9)
    except HTTPError as err:
        res = err
    with res:
        # Never print bodies on failure. Vault errors and responses may contain private data.
        require(res.status in expected, f"{path} returned HTTP {res.status}, expected {expected}")
        content = res.read()
        payload = json.loads(content) if content else {}
        if vault:
            return payload
        audit_id = res.headers.get("Audit-ID")
        require(audit_id, "Kubernetes response is missing the Audit-ID header")
        return payload, audit_id


@contextmanager
def vault():
    with tempfile.TemporaryFile() as logfile:
        proc = subprocess.Popen(["kubectl", "--kubeconfig", str(STATE / "config"), "--context",
                                 "kind-" + cluster(), "-n", "vault-lab", "port-forward",
                                 "pod/vault", ":8200", "--address=127.0.0.1"],
                                stdout=logfile, stderr=subprocess.STDOUT)
        try:
            match = wait("Vault tunnel", lambda: re.search(rb"127.0.0.1:(\d+)", os.pread(logfile.fileno(), 2048, 0)), 20)
            base = "https://127.0.0.1:" + match[1].decode() + "/v1/"
            ctx = ssl.create_default_context(cafile=str(STATE / "tls.crt"))
            yield lambda path, *args, **kwargs: request(ctx, base, path, *args, **kwargs)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


def jwt(ns, account, audience=None):
    args = ["-n", ns, "create", "token", account, "--duration=10m"]
    if audience:
        args.append("--audience=" + audience)
    return k(*args).stdout.strip()


def audit_preflight():
    pod = json.loads(k("-n", "kube-system", "get", "pod",
                       "kube-apiserver-" + cluster() + "-control-plane", "-o", "json").stdout)
    flags = set(pod["spec"]["containers"][0]["command"])
    required = {"--audit-policy-file=/etc/ledger/audit.yaml",
                "--audit-log-path=/var/log/ledger/audit.log"}
    require(required <= flags, "audit flags missing from the API server. Check the kind kubeadm template version")
    report("API server", "audit policy and log path verified on the running control plane")


def access(endpoint):
    ca = k("config", "view", "--minify", "--raw", "-o",
           "jsonpath={.clusters[0].cluster.certificate-authority-data}").stdout
    ctx = ssl.create_default_context(cadata=b64decode(ca).decode())
    token = k("-n", "ledger", "create", "token", "observer", "--duration=10m",
              "--bound-object-kind=Pod", "--bound-object-name=observer").stdout.strip()
    base = endpoint + "/api/v1/namespaces/ledger/"
    info, allowed_id = request(ctx, base, "configmaps/release", token=token, vault=False)
    require(info["data"]["channel"] == "lab", "observer could not read the release")
    # The sentinel Secret deliberately does not exist. The API must reject before lookup.
    denied, denied_id = request(ctx, base, "secrets/sentinel", token=token, vault=False, expected=(403,))
    require(denied["reason"] == "Forbidden", "expected a genuine RBAC denial")
    for verb, resource, sa in [("list", "configmaps", "observer"), ("patch", "pods", "observer"),
                               ("get", "secrets", "sync-reader"), ("list", "pods", "sync-reader")]:
        p = k("-n", "ledger", "auth", "can-i", verb, resource,
              "--as=system:serviceaccount:ledger:" + sa, check=False)
        require(p.returncode == 1 and p.stdout.strip() == "no", "unexpected RBAC grant or evaluation error")
    require(allowed_id != denied_id, "duplicate API audit IDs")
    report("Least privilege", "named ConfigMap read succeeded, sentinel read returned 403, four excess permissions denied")
    return {allowed_id: 200, denied_id: 403}


def falco(path):
    # Use the audit event source only. No kernel module or host process inspection.
    config = {"rules_files": [str(RULES / "falco.yaml")],
              "plugins": [{"name": "k8saudit", "library_path": str(TOOLS / "libk8saudit.so"),
                           "init_config": "", "open_params": str(path)}],
              "load_plugins": ["k8saudit"], "plugins_hostinfo": False,
              "json_output": True, "stdout_output": {"enabled": True},
              "webserver": {"enabled": False}, "log_syslog": False, "log_stderr": True}
    file = BUILD / "falco.yaml"
    file.write_text(json.dumps(config))
    output = run(TOOLS / "falco", "-c", file, "--disable-source", "syscall", "-U").stdout
    return [json.loads(line) for line in output.splitlines() if line.lstrip().startswith("{")]


def detect(node, requests):
    def completed():
        # The rotating log may not exist until the first selected request completes.
        result = run("docker", "exec", node, "cat", "/var/log/ledger/audit.log", check=False)
        if result.returncode and "No such file or directory" in result.stderr:
            return None
        require(result.returncode == 0, "cannot read the kind API audit log")
        rows = (json.loads(line) for line in result.stdout.splitlines() if line.strip())
        events = [e for e in rows if e["auditID"] in requests and e["stage"] == "ResponseComplete"]
        if len(events) < len(requests):
            return None
        require(len(events) == len(requests) and
                {e["auditID"]: e["responseStatus"]["code"] for e in events} == requests,
                "audit response IDs or codes differ from live API requests")
        return events

    events = wait("audit records", completed, 30)
    require(all(e["level"] == "Metadata" and "requestObject" not in e and "responseObject" not in e
                for e in events), "audit log scope changed")
    path = STATE / "events.jsonl"
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    expected = {e["auditID"] for e in events if e["responseStatus"]["code"] == 403
                and e["objectRef"]["resource"] == "secrets" and e["objectRef"]["name"] == "sentinel"}
    alerts = falco(path)
    actual = {a["output_fields"]["ka.auditid"] for a in alerts if a["rule"] == "Ledger secret access denied"}
    require(expected and expected == actual and len(alerts) == len(expected), "Falco alert correlation failed")
    event, = [e for e in events if e["auditID"] in expected]
    report("Falco audit detection", f"{len(alerts)} denied Secret read detected, normal ConfigMap access remained quiet")
    return event, alerts[0]


def benchmark_counts(raw):
    controls = json.loads(raw)["Controls"]
    require(len(controls) == 3 and {group["node_type"] for group in controls} == {"master", "node", "etcd"},
            "incomplete benchmark targets")
    counts = Counter()
    for group in controls:
        statuses = [test["status"] for section in group["tests"] for test in section.get("results") or []]
        require(statuses and set(statuses) <= {"PASS", "FAIL", "WARN", "INFO"}, "invalid benchmark results")
        counts.update(statuses)
    require(counts["PASS"] + counts["FAIL"] > 0, "no evaluated benchmark tests")
    return counts


def finding_ids(raw, status):
    # Emit control identifiers only. Scanner output can contain commands, paths and host details.
    require(status in {"FAIL", "WARN"}, "unknown review category")
    ids = [test["test_number"] for group in json.loads(raw)["Controls"] for section in group["tests"]
           for test in section.get("results") or [] if test["status"] == status]
    require(all(re.fullmatch(r"[0-9]+(?:[.][0-9]+)+", value) for value in ids),
            "unexpected benchmark control identifier")
    return ", ".join(ids) if ids else "None"


def benchmark(node):
    # Execute the pinned tool on the disposable node's filesystem, outside the /tmp tmpfs.
    directory = "/opt/ledger-bench"
    binary = directory + "/kube-bench"
    cfg = directory + "/cfg"
    run("docker", "exec", node, "mkdir", "-p", directory)
    run("docker", "cp", str(TOOLS / "bench") + "/.", node + ":" + directory + "/")
    run("docker", "exec", node, "test", "-r", cfg + "/config.yaml")
    version = run("docker", "exec", node, binary, "version")
    require(version.stdout.strip() == "0.17.0", "unexpected kube-bench version")
    print("Running kube-bench 0.17.0 on the disposable node", flush=True)
    result = run("docker", "exec", node, binary, "run", "--config-dir", cfg,
                 "--config", cfg + "/config.yaml", "--benchmark", "cis-2.0",
                 "--targets", "master,node,etcd", "--json", "--exit-code", "0",
                 timeout=160, check=False)
    if result.returncode:
        reason = (result.stderr or result.stdout).strip().splitlines()
        message = reason[0][:200] if reason and not reason[0].startswith("{") else "no diagnostic"
        raise RuntimeError(f"kube-bench exited {result.returncode}: {message}")
    raw = result.stdout
    counts = benchmark_counts(raw)
    (BUILD / "kube-bench.json").write_text(raw)
    summary = ", ".join(f"{x} {counts[x]}" for x in ("PASS", "FAIL", "WARN", "INFO"))
    print("ASSESSMENT", summary, flush=True)
    report("CIS 2.0 findings", summary + ". Review failed and manual controls separately.")
    for status in ("FAIL", "WARN"):
        report("CIS " + status + " control IDs", finding_ids(raw, status))
