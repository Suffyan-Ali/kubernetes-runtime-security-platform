# Advanced Kubernetes Security Platform

[![Security control verification](https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform/actions/workflows/verify.yml/badge.svg?branch=main)](https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform/actions/workflows/verify.yml)

**Suffyan Ali · Kubernetes engineering portfolio**

**Can a cluster isolate one workload after a denied Secret request while another client keeps working?**

Ledger is a small Go API and a set of repeatable security experiments. The main experiment follows a forbidden Kubernetes request from the API server's audit log to a Falco alert, checks which Pod the credential belongs to, and changes a single network access label. An independent client checks that the backend stays available.

[Ubuntu walkthrough](docs/quickstart.md) · [Architecture](docs/architecture.md) · [Test evidence](docs/evidence.md) · [Operator runbook](docs/operations.md) · [Optional deployments](docs/extensions.md)

![Ledger architecture with release controls, workload response, mesh and identity](docs/architecture.svg)

## What the platform checks

| Security area | Implementation | Observable result |
| --- | --- | --- |
| Runtime protection | [Falco audit rule](controls/falco.yaml), bound Pod identity and guarded [response](governance.py) | A forbidden Secret read produces one matching alert. A permitted ConfigMap read stays quiet. |
| Network isolation | [Calico allow rules](controls/isolation.yaml) and [Istio authorization](controls/authorization.yaml) | Only the observer loses access. A separate mesh experiment distinguishes plaintext failure from a 403. |
| Admission and governance | [Gatekeeper Rego](controls/contract.yaml), Restricted Pod Security and an audit repair | Compliant workload accepted, seven deliberate violations rejected, existing label drift repaired |
| Software supply chain | [Trivy, CycloneDX and Cosign](release.sh) | Scanned image tied to an immutable digest, wrong key rejected, exact reference enforced |
| Compliance and audit | [kube-bench and audit processing](support.py), [drift monitoring](monitor.py) and weekly CI | Dated observations, benchmark findings, missing-control detection and a review procedure |
| Secrets and identity | [Vault, External Secrets and cert-manager](identity.py) | Key and leaf reissued, wrong identities denied, projected credential refreshed without restarting the consumer |

## Reproduce the incident

Use a dedicated Ubuntu x86-64 machine with Docker Engine, Go, Python 3, Bash, curl, jq, OpenSSL and a C compiler. Follow the [prerequisites](docs/quickstart.md) first.

```bash
git clone https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform.git
cd kubernetes-runtime-security-platform
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
bash tools.sh
bash lab.sh check
bash lab.sh up governance
bash lab.sh verify
bash lab.sh demo
cat build/results.md
bash lab.sh down
```

The verification command seeds fixtures, exercises controls and repeats the short incident once. Use `demo` to replay the admission and network response without recreating the cluster. Run `verify` once per fresh profile. If interrupted, inspect the [recovery procedure](docs/operations.md) and clean up with `bash lab.sh down`.

![A metadata-only API event leads to a guarded patch, selective timeout and recovery](docs/response.svg)

## Where to inspect the evidence

In [the recorded three-cluster run](https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform/actions/runs/52570802038), all three jobs passed. The governance profile reproduced the selective block and recovery twice. The identity profile changed the mounted credential without a restart. The mesh profile rejected both direct plaintext and the wrong meshed principal.

The CIS 2.0 scan on the disposable kind node recorded **64 PASS, 11 FAIL, 17 WARN and 0 INFO**. The 11 failed checks need investigation and the 17 warnings need manual review. These results describe that particular node and run.

Open the [workflow history](https://github.com/Suffyan-Ali/kubernetes-runtime-security-platform/actions/workflows/verify.yml) and select a completed run. The governance job records the image gate, admission cases, drift, Falco, containment, recovery and benchmark counts. The mesh job compares request latency before and after an authorization policy. The identity job verifies actual credential delivery and checks Pod continuity. The [evidence guide](docs/evidence.md) explains each assertion and maps the results to NIST CSF functions.

**A successful scan can contain failed security controls.** Read the reported CIS findings separately from the CI status. No certification is claimed.

## What runs where

Each profile uses its own single-node kind cluster. Governance alone uses the ephemeral registry and signing keys. The mesh and identity profiles load local images to isolate those experiments. The harness replays real API events through Falco in batches. Production requires a protected, continuous event pipeline and separately managed signing trust.

[Optional deployments](docs/extensions.md) cover Falco and Tracee kernel sensors, signature verification at admission with Sigstore policy-controller, and an internal AWS ALB with a regional WAF in count mode. These require separate infrastructure. The default workflow checks chart rendering and exercises digest enforcement without deploying those integrations.

## Code map

| Start here | Responsibility |
| --- | --- |
| [main.go](main.go) · [main_test.go](main_test.go) | HTTP API, small edge proxy, bounded probes, rate limiter and credential marker |
| [tools.sh](tools.sh) · [lab.sh](lab.sh) | Pinned tooling, cluster lifecycle and safe command entry points |
| [workload.py](workload.py) · [calico.py](calico.py) | Pod and Service construction, verified CNI configuration |
| [governance.py](governance.py) · [demo.py](demo.py) | Admission, drift repair and repeatable incident response |
| [mesh.py](mesh.py) · [identity.py](identity.py) | Service authentication, authorization, certificate and credential tests |
| [controls](controls) · [test_security.py](test_security.py) | Declarative controls, policy fixtures and negative tests |
| [verify.yml](.github/workflows/verify.yml) | Read-only GitHub Actions matrix, summaries and teardown |

Use synthetic data only. The temporary Vault configuration, lab CA, local HTTP registry and automatic release from containment are for disposable training environments.
