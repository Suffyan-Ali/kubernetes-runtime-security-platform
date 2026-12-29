"""Verify certificate reissuance, Vault Kubernetes auth and ESO volume delivery."""
from base64 import b64decode
import json
import secrets
from support import RULES, STATE, create, jwt, k, ready, report, require, vault, wait
from workload import pod, service


def certificate():
    k("apply", "-f", RULES / "certificates.yaml")
    k("-n", "vault-lab", "wait", "certificate/vault-server", "--for=condition=Ready", "--timeout=180s")

    def material():
        data = json.loads(k("-n", "vault-lab", "get", "secret", "vault-tls", "-o", "json").stdout)["data"]
        return data["tls.crt"], data["tls.key"], data["ca.crt"]

    previous = material()
    k("-n", "vault-lab", "patch", "certificate", "vault-server", "--type=json", "-p",
      json.dumps([{"op": "add", "path": "/spec/dnsNames/-", "value": "vault.vault-lab"}]))

    def renewed():
        current = material()
        if current[0] != previous[0] and current[1] != previous[1] and current[2] == previous[2]:
            return b64decode(current[2])

    ca = wait("cert-manager key and leaf reissuance", renewed, 150)
    (STATE / "tls.crt").write_bytes(ca)
    k("-n", "ledger", "create", "configmap", "vault-ca", "--from-file=ca.crt=" + str(STATE / "tls.crt"))
    report("cert-manager", "Forced SAN update changed certificate and private key under the same CA")


def configure(v, first):
    init = v("sys/init", {"secret_shares": 1, "secret_threshold": 1})
    root = init["root_token"]
    require(not v("sys/unseal", {"key": init["keys"][0]})["sealed"], "Vault remained sealed")

    def write(path, data):
        v(path, data, root, (200, 204))

    write("sys/mounts/secret", {"type": "kv", "options": {"version": "2"}})
    write("secret/data/ledger", {"data": {"key": first, "version": "one"}})
    write("sys/auth/kubernetes", {"type": "kubernetes"})
    write("auth/kubernetes/config", {"kubernetes_host": "https://kubernetes.default.svc:443"})
    for role, rule, ns, sa in [("ledger", "reader", "ledger", "sync-reader"),
                               ("rotate", "writer", "vault-lab", "rotator")]:
        write("sys/policies/acl/" + rule, {"policy": (RULES / (rule + ".hcl")).read_text()})
        write("auth/kubernetes/role/" + role, {
            "bound_service_account_names": [sa], "bound_service_account_namespaces": [ns],
            "audience": "vault", "token_policies": [rule], "token_no_default_policy": True,
            "token_ttl": "180s", "token_max_ttl": "180s"})
    write("auth/token/revoke-self", {})
    report("Vault", "TLS verified, two scoped Kubernetes roles enabled, bootstrap token revoked")


def run_identity(image):
    certificate()
    k("-n", "vault-lab", "create", "configmap", "vault-server", "--from-file=" + str(RULES / "vault.hcl"))
    create(service("vault", "vault-lab", 8200))
    create(pod("vault", image))
    ready("vault-lab", "vault")
    first, second = secrets.token_hex(32), secrets.token_hex(32)
    with vault() as v:
        configure(v, first)
        v("auth/kubernetes/login", {"role": "ledger", "jwt": jwt("ledger", "observer", "vault")}, expected=(403,))
        login = v("auth/kubernetes/login", {"role": "ledger", "jwt": jwt("ledger", "sync-reader", "vault")})
        reader = login["auth"]["client_token"]
        v("auth/token/lookup-self", None, reader)
        require(v("secret/data/ledger", None, reader)["data"]["data"]["key"] == first,
                "Reader failed to retrieve scoped value")
        v("auth/token/revoke-self", {}, reader, (200, 204))
        report("Vault reader", "Scoped login, self-check, read and self-revocation passed")
    k("apply", "-f", RULES / "external.yaml")
    k("-n", "ledger", "wait", "externalsecret/delivered", "--for=condition=Ready", "--timeout=210s")
    client = pod("consumer", image)
    client["spec"]["containers"][0]["volumeMounts"] = [{"name": "credential", "mountPath": "/identity", "readOnly": True}]
    client["spec"]["volumes"] = [{"name": "credential", "secret": {"secretName": "delivered", "defaultMode": 288}}]
    create(client)
    ready("ledger", "consumer")

    def snapshot():
        obj = json.loads(k("-n", "ledger", "get", "pod", "consumer", "-o", "json").stdout)
        return obj["metadata"]["uid"], obj["status"]["containerStatuses"][0]["restartCount"]

    def delivered(secret, version):
        data = json.loads(k("-n", "ledger", "get", "secret", "delivered", "-o", "json").stdout)["data"]
        if b64decode(data["key"]).decode() != secret:
            return False
        return k("-n", "ledger", "exec", "consumer", "--", "/ledger", "mounted",
                 check=False).stdout.strip() == version

    before = snapshot()
    wait("initial projected version", lambda: delivered(first, "one"))
    with vault() as v:
        writer = v("auth/kubernetes/login", {"role": "rotate", "jwt": jwt("vault-lab", "rotator", "vault")})
        token = writer["auth"]["client_token"]
        v("secret/data/ledger", None, token, (403,))
        v("secret/data/ledger", {"options": {"cas": 1}, "data": {"key": second, "version": "two"}},
          token, (200, 204))
    wait("ESO refresh and projected volume update", lambda: delivered(second, "two"), 195)
    require(first != second and before == snapshot(), "consumer restarted during rotation")
    report("Identity boundary", "Wrong reader login and writer read both rejected")
    report("External Secrets", "Two distinct KV values verified, marker one to two, same Pod UID and restart count")
