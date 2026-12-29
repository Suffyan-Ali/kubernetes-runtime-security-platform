"""Isolate transport and authorization decisions with matched clients."""
from support import RULES, create, k, ready, report, require, wait
from workload import pod, service


def run_mesh(image):
    k("apply", "-f", RULES / "mesh.yaml")
    for name in ("edge", "backend"):
        create(service(name, "mesh", 8080))
    for name in ("backend", "edge", "other", "plain"):
        client = pod(name, image)
        ns = "ledger" if name == "plain" else "mesh"
        client["metadata"]["namespace"] = ns
        if name == "edge":
            c = client["spec"]["containers"][0]
            c.update(args=["edge"], ports=[{"name": "http", "containerPort": 8080}],
                     readinessProbe={"httpGet": {"port": 8080, "path": "/health"}, "periodSeconds": 3})
        create(client)
    for name in ("backend", "edge", "other", "plain"):
        ready("ledger" if name == "plain" else "mesh", name, 240)

    def probe(client, server="backend", path="/balance"):
        ns = "ledger" if client == "plain" else "mesh"
        return k("-n", ns, "exec", client, "-c", "service", "--", "/ledger",
                 "probe", "http://" + server + ".mesh.svc.cluster.local:8080" + path).stdout.strip()

    wait("authenticated baseline", lambda: probe("edge") == probe("other") == "200")
    wait("plaintext rejection", lambda: probe("plain") == "reset")
    report("PeerAuthentication", "Two meshed identities succeeded, direct plaintext reset")

    def timings(label):
        result = k("-n", "mesh", "exec", "edge", "-c", "service", "--", "/ledger", "measure")
        p50, p95 = map(int, result.stdout.split())
        require(0 < p50 <= p95, "Invalid timings")
        report(label, f"40 fresh connections, p50 {p50} µs, p95 {p95} µs")

    timings("mTLS baseline")
    k("apply", "-f", RULES / "authorization.yaml")
    wait("unauthorized identity", lambda: probe("other") == "403")
    require(probe("edge") == "200", "approved caller rejected")
    wait("edge forwarding", lambda: probe("plain", "edge") == "200")
    require(probe("plain", "edge", "/unknown") == "403", "unexpected path admitted")
    report("Istio and HTTP", "Approved principal passed, other principal and unknown edge path returned 403")
    timings("mTLS and authorization")
