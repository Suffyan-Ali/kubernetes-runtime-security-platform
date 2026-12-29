"""Immutable lab objects and deliberately invalid offline/server dry-run fixtures."""
import re

VAULT = "hashicorp/vault:2.2.3@sha256:df86384e9c87a4b5fdabfd7440a2f00ca5689cbc78742278d53900dec781bf0f"


def resource(kind, name, namespace, **body):
    return dict(apiVersion="v1", kind=kind, metadata={"name": name, "namespace": namespace}, **body)


def service(name, namespace, port):
    return resource("Service", name, namespace, spec={"selector": {"app": name},
                    "ports": [{"name": "http" if port == 8080 else "https", "port": port, "targetPort": port}]})


def pod(name, image):
    vault = name == "vault"
    if not vault and not re.fullmatch("(?:localhost:[0-9]+/ledger/api@sha256:[a-f0-9]{64}|ledger[.]local/api:rev-[0-9a-f]{12})", image):
        raise ValueError("expected a local revision image")
    labels = {"app": name}
    account = "reviewer" if vault else "default"
    c = dict(name="ledger", image=image, imagePullPolicy="Never",
             resources={"requests": {"cpu": "20m", "memory": "24Mi"},
                        "limits": {"cpu": "500m", "memory": "96Mi"}},
             securityContext={"allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True,
                              "capabilities": {"drop": ["ALL"]}})
    spec = dict(automountServiceAccountToken=vault, serviceAccountName=account, containers=[c],
                securityContext={"runAsNonRoot": True, "runAsUser": 10001, "runAsGroup": 10001,
                                 "fsGroup": 10001, "seccompProfile": {"type": "RuntimeDefault"}})
    if vault:
        c.update(name="vault", image=VAULT, imagePullPolicy="IfNotPresent", command=["/bin/vault"],
                 args=["server", "-config=/config/vault.hcl"],
                 env=[{"name": "HOME", "value": "/tmp"}],
                 readinessProbe={"tcpSocket": {"port": 8200}, "periodSeconds": 2},
                 volumeMounts=[{"name": "config", "mountPath": "/config", "readOnly": True},
                               {"name": "tls", "mountPath": "/tls", "readOnly": True},
                               {"name": "tmp", "mountPath": "/tmp"}])
        c["resources"]["limits"] = {"cpu": "1", "memory": "512Mi"}
        spec["volumes"] = [{"name": "config", "configMap": {"name": "vault-server"}},
                           {"name": "tls", "secret": {"secretName": "vault-tls", "defaultMode": 288}},
                           {"name": "tmp", "emptyDir": {"medium": "Memory", "sizeLimit": "32Mi"}}]
    else:
        account = name if name in ("observer", "edge", "other") else "default"
        spec["serviceAccountName"] = account
        c["name"] = "service"
        c["args"] = ["serve" if name == "backend" else "idle"]
        labels.update({"owner": "platform", "access": "open"})
        if name == "backend":
            c["ports"] = [{"name": "http", "containerPort": 8080}]
            c["readinessProbe"] = {"httpGet": {"path": "/health", "port": 8080}, "periodSeconds": 2}
    result = resource("Pod", name, "vault-lab" if vault else "ledger", spec=spec)
    result["metadata"]["labels"] = labels
    return result
