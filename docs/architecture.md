# Architecture and trust boundaries

[Overview](../README.md) · [Run the lab](quickstart.md) · [Evidence](evidence.md)

Ledger answers `GET /balance` with a fixed availability marker. There are no customers or account balances. The application is deliberately small so that a failed security test is easy to trace. The same binary also serves as a client, checks a mounted credential without printing it and forwards one allowed route at the edge.

![Architecture of the isolated governance, mesh and identity profiles](architecture.svg)

## Why separate the profiles?

A policy that allows just the verified Ledger image would reject an injected Istio sidecar. A network policy that only permits the backend on port 8080 would also block unrelated traffic such as DNS. The three profiles let us change one decision at a time. Each starts with a fresh single-node kind cluster, Calico VXLAN, CoreDNS and a scoped metadata audit policy. Only governance runs the signature gate and applies the restrictive network policies.

| Profile | Question | Evidence collected |
| --- | --- | --- |
| Governance | Can a workload run, and can the platform limit it after a denied request? | Release digest, admission decisions, Gatekeeper audit, Falco event, Calico probes, CIS findings |
| Mesh | Is this caller authenticated and allowed to use this route? | Plaintext reset, allowed principal, rejected principal, rejected path and request timings |
| Identity | Can credentials change while the application stays up? | Reissued leaf and key, two failed permission checks and updated volume marker with unchanged Pod identity |

A combined environment needs a signed inventory for injected containers, a tightly scoped exception process, explicit DNS and control-plane flows, HA webhooks and end-to-end tests with every control enabled. Passing three isolated tests does not demonstrate that composition.

## 1. Decide what can enter the cluster

[release.sh](../release.sh) builds a single Go binary in a scratch image. It records the local image ID, requires a Trivy result for that binary, blocks HIGH or CRITICAL vulnerabilities and emits a CycloneDX bill of materials. A registry on a random host loopback port stores the candidate. The script compares the pushed digest's image ID with the scanned ID before signing.

Cosign signs the immutable registry reference. Verification must succeed with the ephemeral release public key, return the same manifest digest and fail with a different key. The node pulls that digest. Only then does the script write the approved reference. No private keys enter the Docker build context.

[Governance](../governance.py) inserts the reference into a [LedgerRelease constraint](../controls/constraint.yaml). The [Rego template](../controls/contract.yaml) checks the image against that exact string, plus the owner label, explicit token opt-out, read-only root and CPU limit. The template iterates over application, init and ephemeral containers that reach it. Protect the `pods/ephemeralcontainers` subresource with RBAC and confirm actual webhook coverage before enabling debug access. Tests cover the main container and init image.

The Kubernetes Restricted standard independently rejects privilege escalation. The lab uses an actual Pod for the accepted path and server dry runs for deliberately invalid objects. It only treats a rejection as success when the expected reason matches.

**Trust boundary.** This is a verified-digest handoff. The local deployer can set policy and is trusted. A signature check is performed during promotion. Gatekeeper compares the digest at admission. [Direct signature verification at admission](extensions.md) is a separate configuration for a reachable TLS registry.

## 2. Reconcile existing resources

Admission checks new requests. An older Pod may already be missing an ownership label. The lab creates one harmless example before installing the constraint. Gatekeeper's audit finds the missing owner. The script checks the selected name, image and missing label, and includes UID and resource-version preconditions in a JSON Patch. It waits for a newer audit with zero reported violations.

A change in resource version stops the patch to avoid overwriting concurrent work. This repair covers a known lab fixture only. Automatically assigning an arbitrary production workload to a team could hide a genuine ownership problem.

## 3. Connect API activity to a network decision

![Falco detection, guarded JSON Patch and recovery checks](response.svg)

1. The runner obtains a short-lived token bound to the `observer` Pod. It uses that token from the harness to request one named ConfigMap and one nonexistent Secret. The latter must return 403 before a lookup can return 404. The request exercises a workload identity without mounting its credential in the application.
2. The API server records metadata for this particular account, verb, namespace and pair of resource types. The harness matches both response headers to completed audit events. It rejects events containing request or response bodies.
3. Falco reads these real events through its Kubernetes audit plugin. The allowed request stays quiet. One rule must produce an alert for the denied request with the same audit ID. This repeatable replay has no always-on event receiver.
4. The responder checks the rule, audit ID, 120-second freshness window, status, resource name, service account, current Pod UID and access label. Kubernetes impersonation limits the response patch to the responder Role. The JSON Patch tests the UID and resource version again at write time.
5. Changing `access=open` to `access=contained` removes the match for the TCP 8080 allow rules. With default deny still in place a fresh observer connection times out. The independent partner must still get the correct HTTP 200 body. The harness checks identity before restoring the label and repeating the successful probe.

A bound token identifies the associated Pod, not the physical origin of an API call. Production correlation should include network and node evidence. A 403 can be a configuration error. Real release from containment requires investigation. RBAC restricts patch to the named Pod but does not restrict individual fields. A production admission rule should constrain the field change as well.

## 4. Separate transport from authorization

[mesh.py](../mesh.py) gives the backend a STRICT [PeerAuthentication](../controls/mesh.yaml). Before adding authorization, two meshed identities both succeed and a direct non-mesh connection resets. The [AuthorizationPolicy](../controls/authorization.yaml) then limits the backend to the edge service account, TCP 8080 and GET /balance. The other authenticated client now receives 403.

A plain client can still reach the edge. The Go proxy accepts only the permitted application request and forwards it to the backend through the sidecar. Its health endpoint is local. The backend limits accepted balance requests to 20 per one-second window per process. A local 429 protects this example from a small burst. Upstream filtering is needed to protect shared bandwidth.

## 5. Deliver identity and rotate credentials

```mermaid
sequenceDiagram
    participant CM as cert-manager
    participant V as Vault
    participant E as External Secrets
    participant K as Kubernetes
    participant P as Consumer
    CM->>K: Issue and reissue Vault TLS material
    K->>V: Mount server identity
    E->>K: Request token for sync-reader
    E->>V: Authenticate with scoped JWT over TLS
    V->>K: TokenReview
    K-->>V: Valid service account
    V-->>E: Scoped read access
    E->>V: Read ledger KV v2
    E->>K: Reconcile delivered Secret
    K->>P: Refresh projected volume
    P-->>K: Read non-secret version marker
```

The temporary issuer signs a Vault leaf with a 24-hour duration and an eight-hour renewal window. A SAN change triggers reissuance before Vault starts. The test compares the old and new key and certificate and verifies that the CA stayed the same. It demonstrates reissuance. Expiry-driven renewal, trust-root rollover and live listener reload require separate long-running tests.

Vault uses in-memory storage with TLS and a dedicated TokenReview service account. The bootstrap token is revoked after setup. The reader role binds `ledger/sync-reader` to the `vault` audience. The writer binds `vault-lab/rotator` and cannot read the stored value. The second write requires the expected KV version to avoid a lost update.

ESO refreshes every ten seconds. The consumer mounts a read-only directory without `subPath`, reopens the files and prints only the version. The harness also checks the actual Secret value in memory, then compares the Pod UID and restart count across rotation. Kubelet projection can take longer than the ESO interval. A production application must reload its credentials and handle overlap with the previous version.

## Trust assumptions

The runner, Docker daemon, cluster administrators, pinned release sources and disposable node are trusted. This design cannot defend against a malicious host administrator. Restrict administrative and impersonation rights, keep signing isolated from deployment, encrypt Kubernetes Secrets at rest, scope access to ESO objects, and keep protected audit copies outside the cluster. See [operational limits](operations.md) for failure handling.
