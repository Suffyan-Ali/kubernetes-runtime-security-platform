# Extending the lab

[Overview](../README.md) · [Runbook](operations.md) · [Evidence](evidence.md)

The standard workflow requires no public registry writes, cloud account or host kernel sensors. The three extensions below require separate environments. Review all manifests and the target context before installation. Never apply the entire `controls` directory. It contains templates, chart values and audit configuration in addition to Kubernetes resources.

## A. Falco and Tracee on a dedicated Linux host

The standard test uses Falco's Kubernetes audit source. A kernel sensor observes different events. Executing a program inside a container creates process activity that an API audit record alone cannot describe.

1. Choose an isolated, disposable Linux VM that you own, with a kernel supporting modern eBPF, BTF and the required probes. Use a local Docker daemon. The node shares its kernel with the VM. Never run this extension on a shared runner. Kernel agents have broad visibility and privileged access.
2. Complete the [governance lab](quickstart.md). Look at `build/falco-kernel.yaml` and `build/tracee.yaml` after the render checks. Review host paths, privileges, resources and image references. Keep routine processes and real credentials off this machine.
3. Verify the host and deploy the two pinned charts into the recorded cluster only.

```bash
test -r /sys/kernel/btf/vmlinux
bash lab.sh sensors
bash lab.sh k -n falco rollout status ds/falco --timeout=180s
bash lab.sh k -n tracee rollout status ds/tracee --timeout=180s
bash lab.sh k get policies.tracee.aquasec.com ledger-exec
bash lab.sh demo --sensors
```

4. The demo emits a harmless `/ledger marker` in the observer. The [Falco rule](../controls/falco-kernel.yaml) watches the executable and argument. The [Tracee policy](../controls/tracee-policy.yaml) selects container execution events with the Ledger command. The verifier looks for both markers in a recent log window. This is a functional signal check. Correlating individual kernel events in production also needs container IDs, process IDs and timestamps.
5. If the marker is missing, check DaemonSet readiness, operator status, kernel/BTF compatibility and JSON output before changing the rule. Do not weaken host security settings to force a pass. Tear down the entire disposable cluster with `bash lab.sh down`.

Audit replay is independently tested. The kernel verification command requires an appropriate host. Do not report a kernel result from a Helm render.

## B. Verify signatures directly at admission

The standard workflow first verifies a digest and submits that exact digest to Gatekeeper. This extension adds an independent signature decision. Use a separate disposable cluster with an approved HTTPS registry reachable from both the webhook and nodes. Use a registry repository dedicated to this exercise. The loopback registry and temporary lab keys are intentionally unsuitable.

1. Use an authorized pipeline to scan and sign a test image by digest in that registry. Produce a second, different unsigned test digest in the same repository. Confirm that the registry retains both OCI signatures and manifests. Use the public verification key only. Keep the signing key outside the cluster.
2. Review the target context and render the pinned chart first. The following commands use an explicitly selected sandbox kubeconfig, separate from the lab. Provide the environment values locally. `IMAGE_GLOB` is a repository match pattern, for example `registry.example.org/ledger/**`. Review how the controller matches the chosen pattern.

```bash
: "${SANDBOX_KUBECONFIG:?set the separate sandbox kubeconfig}"
: "${IMAGE_GLOB:?set an approved registry path glob}"
: "${PUBLIC_KEY_FILE:?set the release public key file}"
export KUBECONFIG="$SANDBOX_KUBECONFIG"
export IMAGE_GLOB PUBLIC_KEY_FILE
.tools/kubectl config current-context
.tools/helm template policy-controller .tools/policy-controller.tgz -n cosign-system >build/controller.yaml
python3 - <<'PY'
import os, pathlib, yaml
policy = yaml.safe_load(pathlib.Path("controls/registry-policy.yaml").read_text())
key = pathlib.Path(os.environ["PUBLIC_KEY_FILE"]).read_text().strip()
if not key.startswith("-----BEGIN PUBLIC KEY-----") or not key.endswith("-----END PUBLIC KEY-----") or "PRIVATE" in key:
    raise ValueError("Expected a public key only")
policy["spec"]["images"][0]["glob"] = os.environ["IMAGE_GLOB"]
policy["spec"]["authorities"][0]["key"]["data"] = key + "\n"
pathlib.Path("build/registry-policy.yaml").write_text(yaml.safe_dump(policy))
PY
```

3. Confirm the context is the dedicated sandbox. Check webhooks, RBAC and the public-key fingerprint against the approved release trust root. Install into this fresh environment only.

```bash
.tools/helm install policy-controller .tools/policy-controller.tgz \
  -n cosign-system --create-namespace --wait --timeout 5m
.tools/kubectl apply -f build/registry-policy.yaml
.tools/kubectl create namespace signature-check
.tools/kubectl label namespace signature-check policy.sigstore.dev/include=true
```

4. Set `SIGNED_REF` and `UNSIGNED_REF` to two different digest references under that pattern. Run the same server-side dry run for each one. The signed request must pass. The unsigned request must fail with a signature-policy error. A timeout, wrong image path, missing credentials, failed DNS or unrelated admission rejection is inconclusive.

```bash
: "${SIGNED_REF:?set signed digest reference}" "${UNSIGNED_REF:?set unsigned digest reference}"
.tools/kubectl -n signature-check run trusted --image="$SIGNED_REF" --restart=Never --dry-run=server
.tools/kubectl -n signature-check run unsigned --image="$UNSIGNED_REF" --restart=Never --dry-run=server
```

5. Test key rollover and unavailability in this sandbox before rollout. Delete the disposable environment after review. For a real release use managed keys or an approved workload identity, transparency verification, provenance checks and protected changes to trust policies.

## C. Protect an internal AWS entry point

[Ingress](../controls/ingress.yaml) declares an internal Application Load Balancer with HTTPS, IP targets, a health path and one exact application path. [CloudFormation](../controls/edge.yaml) associates a regional web ACL with a dedicated ALB. The default mode counts matching requests. It cannot stop traffic until the enforcement setting changes.

1. In a separately authorized AWS environment, plan the VPC, dedicated subnets, AWS Load Balancer Controller, security groups, ingress sources, DNS, ACM certificate and budget. Replace the certificate ARN and placeholder hostname in a working copy. The test Pod must be replaced by a managed edge Deployment with health checks, redundancy and explicit resource budgets. Ensure security groups prevent direct access to backend targets.
2. Confirm that the ALB-to-edge path matches the chosen TLS design. The supplied listener terminates HTTPS at the ALB and forwards HTTP inside the private network. Strict mTLS starts between the meshed edge and backend. Configure target TLS or a trusted gateway separately if that hop must also be encrypted.
3. Check that the ALB has no existing web ACL association before using the template. Supply its ARN in the same region. Review a change set with `Enforcement=Count`. The rate rule tracks source IP with a 600-request threshold over 60 seconds. The managed common rule group also runs in count mode.
4. Review CloudWatch rule metrics across normal peaks and shared NAT traffic. Choose thresholds with the application owner. A controlled move to `Block` activates rate blocking and the managed group's configured actions. Restore `Count` if legitimate traffic is affected. AWS rate rules are approximate.
5. Confirm provider DDoS coverage, configure monitoring and agree on escalation criteria. For a public service, evaluate an appropriate edge distribution, origin restrictions and provider protection. The web ACL and process rate limiter alone cannot protect against upstream bandwidth exhaustion.

No AWS resources are created by CI. The template has been linted. A deployed association, positive and negative request tests and operator review are still required before claiming live protection.
