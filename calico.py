"""Adapt verified upstream Calico manifest to the kind VXLAN overlay."""
import hashlib
import yaml
from support import require

DIGEST = "3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495"


def calico(data, pool):
    require(hashlib.sha256(data).hexdigest() == DIGEST, "Calico manifest checksum mismatch")
    docs = [obj for obj in yaml.load_all(data, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader)) if obj]
    for obj in docs:
        obj.pop("status", None)  # status belongs to the API server
    index = {(m["kind"], m["metadata"]["name"]): m for m in docs}
    index["ConfigMap", "calico-config"]["data"]["calico_backend"] = "vxlan"
    containers = index["DaemonSet", "calico-node"]["spec"]["template"]["spec"]["containers"]
    node = next(c for c in containers if c["name"] == "calico-node")
    overrides = {"IP_AUTODETECTION_METHOD": "kubernetes-internal-ip", "CLUSTER_TYPE": "k8s",
                 "CALICO_IPV4POOL_CIDR": pool, "CALICO_IPV4POOL_IPIP": "Never", "CALICO_IPV4POOL_VXLAN": "Always"}
    node["env"] = [e for e in node["env"] if e["name"] not in overrides]
    node["env"].extend({"name": k, "value": val} for k, val in overrides.items())
    for probe in ("livenessProbe", "readinessProbe"):
        check = node[probe]["exec"]
        check["command"] = [arg for arg in check["command"] if not arg.startswith("--bird-")]
    return {"apiVersion": "v1", "kind": "List", "items": docs}
