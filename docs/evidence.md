# Verification and compliance evidence

[Overview](../README.md) · [Architecture](architecture.md) · [Quick start](quickstart.md) · [GitHub Actions](https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform/actions/workflows/verify.yml)

## Read the results

Select a completed run for the commit under review. Check the status of all three matrix jobs and then read their summary tables. A partially completed run may contain passing rows from an earlier step. Failed or cancelled jobs cannot establish a full pass.

The [workflow](../.github/workflows/verify.yml) requests read-only repository access and runs on pushes to main, pull requests, manual dispatch and Mondays at 04:17 UTC. Each job provisions its own disposable cluster and attempts cleanup even after failure. Summaries contain observations. The workflow does not upload raw audit records, kubeconfigs, credential material or the local registry.

| Claim | Positive check | Failure or control case |
| --- | --- | --- |
| Reproducible controls | Go tests with the race detector, Python tests, Istio validation and six chart renders | Changed Calico bytes, wrong image format, incomplete CIS targets and stale audit data fail local checks |
| Verified release | Scanned image ID matches the pushed image and signature digest | A different verification key must fail with a signature error |
| Policy enforcement | Valid Pod passes server dry run and the workload runs | Wrong owner, image, init image, writable root, token mount and missing CPU limit are denied. Restricted denies escalation. |
| Retrospective audit | A pre-existing missing label appears and a later scan becomes clean | Same audit timestamp or a continuing violation prevents success |
| Least privilege | One named ConfigMap returns 200 | Sentinel Secret returns 403. Additional list, patch and read rights are checked separately. |
| Response safety | Exact audit ID and bound UID permit one conditional patch | Wrong event, stale timestamp, replaced Pod, unrelated alert and wrong target fail local tests |
| Network containment | Partner stays available and the same observer recovers | New observer connections must time out while isolated |
| Service identity | Approved edge identity reaches backend over mTLS | Plaintext resets. The other meshed identity receives 403 after policy. Unknown edge path is denied. |
| Credential lifecycle | New material reaches the Kubernetes Secret and version marker changes inside the same Pod | Wrong reader login and writer read must fail. The consumer cannot restart during the test. |
| Certificate renewal mechanism | SAN change causes new certificate and key under the same CA | An unchanged key or changed trust root fails the comparison |
| CIS execution | Parse results for control plane, node and etcd | Missing target, no evaluated results or an unknown status fails the parser |
| Optional components | Helm rendering, CRD shape checks and CloudFormation linting | Kernel sensors, AWS enforcement and registry-connected admission need the separate [extension procedures](extensions.md) |

## Local evidence inventory

| File | What it proves | Sharing policy |
| --- | --- | --- |
| `build/results.md` | Checks completed for the current profile | Review before sharing |
| `build/trivy.json` | Vulnerability scanner results and image identity | Internal. Includes dependency details. |
| `build/sbom.cdx.json` | CycloneDX software inventory | Internal release evidence |
| `build/signature.json` | Cosign verification output | Inspect the digest before sharing |
| `build/compliance.jsonl` | Sample times, audit freshness, violation count and failed checks | Review and export selected fields |
| `build/kube-bench.json` | Detailed benchmark results and remediation text | Restricted to operators |
| `.state/` | Cluster access, temporary identity material, local promotion and metadata events | Never commit or share. Removed at teardown. |

`build/results.md` is reset by `up`. Running the demo again appends fresh observations. Capture the commit and UTC time alongside the summary before starting another profile.

## Manual review of CIS findings

The test uses kube-bench 0.17.0 with the CIS 2.0 profile and `master,node,etcd` targets on the kind node. These are configuration checks. They do not cover every managed service, business process, legal requirement or all Kubernetes policies. Record each assessment's cluster type and benchmark version.

```bash
jq -r '.Controls[] | .node_type as $node | .tests[].results[]? |
  select(.status=="FAIL" or .status=="WARN") |
  [$node, .test_number, .status, .test_desc] | @tsv' build/kube-bench.json
```

- **PASS** means the selected check met its test condition.
- **FAIL** requires investigation. Reproduce the check, identify the owner, plan the change, retest and record a reference to the fix.
- **WARN** requires a human decision or additional evidence. Assign a due date and reviewer.
- **INFO** is contextual. Keep it separate from evaluated pass and fail totals.

A green CI job establishes that the scan executed and the output met the parser contract. Security findings remain visible. A production release policy should explicitly block unresolved high-risk findings or require an approved time-limited exception. This lab reports them without changing the host.

For a review record, capture the check ID, observed status, affected target, applicability, evidence, action, owner, due date, exception expiry, reviewer, retest date and final disposition. Never change a failing status to passing because the environment is a lab.

## Continuous checks and control ownership

Gatekeeper audits every 12 seconds while the governance cluster exists. [The local monitor](../monitor.py) reads the latest snapshot and tests freshness within 90 seconds, zero violations, the approved digest, enforcement action, namespace and Pod scope, Restricted labels and exact network policy names. It stops on drift. Capture its exit status in the supervising process. These selected checks cannot detect every policy-body change.

The weekly GitHub job tests for regressions and newly reported image vulnerabilities on a newly provisioned lab. It has no access to a persistent production cluster. A production collector would use read-only scoped credentials, authenticated transport, protected retention, alerts on missing samples and a separately approved remediation service.

| NIST CSF 2.0 function | Evidence from this exercise | Additional organizational evidence |
| --- | --- | --- |
| Govern | Reviewed policy source, role boundaries, exception procedure | Approved risk tolerance and change ownership |
| Identify | Software inventory and benchmark findings | Asset inventory, data classification and dependency owners |
| Protect | Admission, signatures, Restricted Pods, mTLS, secret rotation | Key custody, HA controls and access reviews |
| Detect | Metadata events, Falco alert, drift report | Sensor coverage, retention and missed-event alarms |
| Respond | Guarded label patch and independent client check | Incident authority, escalation and manual release |
| Recover | Same-Pod access restored and rechecked | Restore drills, recovery objectives and post-incident review |

This is a mapping of engineering evidence to functions. It is not a NIST assessment or certification.

## Latency experiment

The mesh job makes 40 sequential requests from the same edge container before adding the authorization rule and 40 after the expected denial has propagated. Each probe uses a new HTTP client connection, checks the body and status and waits at least 100 ms between starts. The application reports nearest-rank p50 and p95 in microseconds. It fails the experiment if any sample is incorrect.

Both phases already have mTLS. Proxy connections can be reused upstream. The timing includes client-side work and network effects. A difference is an observation on one runner, not a causal estimate of policy overhead. Repeat phases in alternating order on a stable host, collect CPU, memory, packet drops, admission latency and detector loss under realistic concurrency, and compare against an agreed budget before making a performance claim.

## Primary references

- Kubernetes [Restricted standard](https://kubernetes.io/docs/concepts/security/pod-security-standards/), [dynamic admission](https://kubernetes.io/docs/reference/access-authn-authz/extensible-admission-controllers/) and [auditing](https://kubernetes.io/docs/tasks/debug/debug-cluster/audit/).
- [Gatekeeper templates](https://open-policy-agent.github.io/gatekeeper/website/docs/constrainttemplates/), [audit](https://open-policy-agent.github.io/gatekeeper/website/docs/audit/) and [kube-bench](https://github.com/aquasecurity/kube-bench).
- [Falco on Kubernetes](https://falco.org/docs/setup/kubernetes/), [Falco plugins](https://github.com/falcosecurity/plugins/tree/main/plugins/k8saudit) and [Tracee](https://github.com/aquasecurity/tracee).
- [Calico policies](https://docs.tigera.io/calico/latest/network-policy/get-started/kubernetes-policy/kubernetes-network-policy), [Istio peer authentication](https://istio.io/latest/docs/reference/config/security/peer_authentication/) and [authorization](https://istio.io/latest/docs/reference/config/security/authorization-policy/).
- [Trivy image scanning](https://trivy.dev/latest/docs/target/container_image/), [Cosign verification](https://docs.sigstore.dev/cosign/verifying/verify/) and [Sigstore policy-controller](https://docs.sigstore.dev/policy-controller/overview/).
- [Vault authentication](https://developer.hashicorp.com/vault/docs/auth/kubernetes), [token API](https://developer.hashicorp.com/vault/api-docs/auth/token), [External Secrets Vault provider](https://external-secrets.io/latest/provider/hashicorp-vault/), [v3.0.0 provider code](https://github.com/external-secrets/external-secrets/tree/v3.0.0/providers/v1/vault) and [cert-manager Certificate](https://cert-manager.io/docs/usage/certificate/).
- [AWS WAF rate rules](https://docs.aws.amazon.com/waf/latest/developerguide/waf-rule-statement-type-rate-based.html), [DDoS protection](https://docs.aws.amazon.com/waf/latest/developerguide/ddos-overview.html), [NIST CSF](https://www.nist.gov/cyberframework) and [NIST SP 800-190](https://csrc.nist.gov/pubs/sp/800/190/final).
