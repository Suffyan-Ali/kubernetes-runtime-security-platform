# Run Ledger on Ubuntu

[Overview](../README.md) · [Design](architecture.md) · [Troubleshooting](operations.md)

Use a dedicated x86-64 Linux machine with a local Docker Engine, internet access and space for container images. A practical starting allocation is 4 vCPUs, 8 GiB of available RAM and 20 GiB of free disk for one profile. That is a planning estimate. For a smaller laptop, start with the offline checks and review the linked CI runs.

## 1. Prepare the machine

Use Ubuntu 24.04 with Bash, [Docker Engine](https://docs.docker.com/engine/install/ubuntu/) and [Go](https://go.dev/doc/install). CI uses Go 1.27.5. The project requires Go 1.25 or newer. Use a current patched build because Trivy also checks Go dependencies. Docker access is highly privileged. Use a dedicated lab host and never point the Docker client at a production machine.

```bash
sudo apt-get update
sudo apt-get install -y git curl ca-certificates python3-venv jq openssl build-essential
docker context show
docker info --format '{{.ServerVersion}}'
go version
uname -sm
```

Check for `Linux x86_64` and a local Docker daemon. Confirm the kind Pod range `10.244.0.0/16` does not overlap a VPN or local route. Run the following commands in one terminal as a regular user.

```bash
git clone https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform.git
cd kubernetes-runtime-security-platform
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
bash tools.sh
bash lab.sh check
```

`tools.sh` verifies pinned downloads before installation in `.tools/`. The first download is large. The checks run Go vet, race-enabled HTTP tests, Python tests including the Falco audit engine, six Helm renders and Istio validation. These checks use no cluster. After downloads, you can repeat them without provisioning anything.

## 2. Start governance

```bash
bash lab.sh up governance
bash lab.sh k get nodes
bash lab.sh k -n gatekeeper-system get deployments
bash lab.sh verify
cat build/results.md
```

The script creates one uniquely named kind cluster. It keeps the kubeconfig under `.state/`. The `k` wrapper uses that file and the recorded context. It installs Calico, builds and scans the binary, signs the image in an ephemeral local registry, pulls the verified digest into the node, and installs Gatekeeper. The verification command creates fixtures once. If it fails, inspect the [runbook](operations.md) before rebuilding.

The expected sequence is a policy denial, a clean audit after repair, one Falco alert, selective network containment, recovery and a benchmark report. A benchmark can contain failures even when the job is green. Check the counts.

## 3. Repeat the short demonstration

```bash
bash lab.sh k -n ledger get pods -L owner,access
bash lab.sh k -n ledger get networkpolicies
bash lab.sh k get ledgerreleases.constraints.gatekeeper.sh verified-release \
  -o jsonpath='{.status.totalViolations}{"\n"}'
bash lab.sh demo
```

`demo` sends two server dry runs, differing only in the owner label. It then repeats the authorized ConfigMap read and the forbidden Secret read, checks the Falco correlation, temporarily isolates the observer and restores it. A new connection has a three-second timeout. If both clients fail, the test fails. This protects against mistaking a general outage for a successful response.

Inspect only the safe fields below. Avoid showing your terminal history, the full kubeconfig, raw tokens or any Secret data during a presentation.

```bash
jq -c '{verb,resource:.objectRef.resource,code:.responseStatus.code,id:.auditID}' .state/events.jsonl
jq -r '.bomFormat, (.components | length)' build/sbom.cdx.json
jq -r '.[0].critical.image["docker-manifest-digest"]' build/signature.json
jq -r '.Controls[].tests[].results[]? | [.test_number, .status] | @tsv' build/kube-bench.json | head -15
```

## 4. Monitor drift

```bash
bash lab.sh monitor --samples 3 --interval 15
tail -3 build/compliance.jsonl
```

Each line includes UTC observation and audit times. The monitor stops with a nonzero exit on stale data, a missing dependency or a failed check. To poll until stopped, run `bash lab.sh monitor --samples 0 --interval 30` and press Ctrl+C before cleanup. A repeated timestamp means the audit has not refreshed yet. The monitor checks policy names, namespace labels, constraint configuration and reported violations. Keep traffic probes in the test plan because inventory alone cannot verify packet filtering.

## 5. Save observations and switch to mesh

The next `up` resets the current profile's report files. Save a sanitized summary before switching. Local raw reports may reveal cluster details. Keep them private.

```bash
mkdir -p build/history
cp build/results.md build/history/governance.md
bash lab.sh down
bash lab.sh up mesh
bash lab.sh verify
bash lab.sh k -n mesh get pods
bash lab.sh k -n mesh get peerauthentications,authorizationpolicies
cat build/results.md
```

Look for the two containers in the meshed Pods, a direct plaintext reset and the different responses to the same backend URL.

```bash
for caller in edge other; do
  bash lab.sh k -n mesh exec "$caller" -c service -- /ledger probe \
    http://backend.mesh.svc.cluster.local:8080/balance
done
cp build/results.md build/history/mesh.md
bash lab.sh down
```

The first identity should receive 200 and the second 403. See [timing interpretation](evidence.md) before comparing the measurements.

## 6. Rotate a credential

```bash
bash lab.sh up identity
bash lab.sh verify
bash lab.sh k -n vault-lab get certificates
bash lab.sh k -n ledger get secretstores,externalsecrets
bash lab.sh k -n ledger exec consumer -- /ledger mounted
cat build/results.md
cp build/results.md build/history/identity.md
bash lab.sh down
deactivate
```

Look for Ready conditions and the marker `two`. The test has already checked that the real random value changed and the Pod did not restart. The vault is disposable. Never use real credentials.

## 7. Confirm cleanup

```bash
.tools/kind get clusters
docker ps --filter 'name=ledger-' --format '{{.Names}}'
test ! -e .state/name
```

Check that the recorded cluster and registry are gone. The helper leaves verified tools, cached upstream images and local reports available. It does not prune Docker or delete unrelated clusters. Run `bash lab.sh down` after any interrupted profile while the matching state is still present. One working copy supports one active profile.
