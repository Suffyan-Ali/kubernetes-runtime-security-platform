# Operator runbook

[Overview](../README.md) · [Setup](quickstart.md) · [Control evidence](evidence.md) · [Deployment options](extensions.md)

## First response

Stop the failing step. Record the exact commit, profile, job URL, time, expected result and last passing observation. Do not run a second `up` over an existing lab. Use the wrapper so commands stay inside the recorded local context.

```bash
git rev-parse HEAD
cat .state/name .state/profile
bash lab.sh k get nodes -o wide
bash lab.sh k get pods -A
bash lab.sh k get events -A --sort-by=.metadata.creationTimestamp | tail -25
cat build/results.md
```

Events may contain resource names or internal addresses. Redact them before sharing. Avoid shell tracing, dumping environment variables, full Vault responses, raw Kubernetes Secrets and kubeconfigs.

## Diagnostic paths

| Symptom | First check | Recovery |
| --- | --- | --- |
| Tool checksum mismatch | Compare the exact release and checksum with its upstream release page | Stop. Review an updated pin in a separate change. Never skip verification. |
| Node remains NotReady | Calico DaemonSet, Pod CIDR conflict, Docker networking, image events | Correct the host route or pull issue and recreate the lab. Do not install a second CNI. |
| Trivy cannot finish | Distinguish DB download failure, missing binary evidence and real findings | Restore database access or rebuild with patched dependencies. Keep promotion blocked until a fresh pass. |
| ImagePullBackOff or ErrImageNeverPull | Confirm the promoted digest and that the image is present on the recorded node | Rebuild the disposable profile. Never replace the digest with a mutable tag. |
| Gatekeeper cannot start | Look for Calico FailedCreatePodSandBox and a call to `validation.gatekeeper.sh` | Ensure the validating match condition is scoped to Ledger Pods. Internal address allocation must not depend on that webhook. |
| Compliant Pod rejected | Inspect Restricted messages, constraint parameters and webhook endpoints | Correct the Pod or approved policy. Do not disable the namespace protection to make the test pass. |
| Audit timestamp stops moving | Check the audit Deployment and audit interval | Keep alerting on stale evidence. A stale zero cannot prove compliance. |
| No Falco match | Compare API response IDs, terminal audit stage, account and plugin errors | Re-run the safe demo only after the recording path works. Never broaden logging to Secret bodies. |
| Both clients time out | Check backend readiness and Calico before changing access | Treat as a possible outage. Verify direct Pod IP and TCP 8080, then compare both clients. |
| Mesh probe says `dns` | Confirm CoreDNS, service name, EndpointSlices and namespace | Repair name resolution first. DNS failure is inconclusive for authorization. |
| Wrong caller gets 200 | Confirm sidecar injection and ALLOW policy selectors and principal | Block rollout and retest after control-plane propagation. |
| InvalidProviderConfig | Check Vault TLS chain, audience, reviewer rights and token self-lookup | Confirm the scoped login test passes. Avoid adding wildcard privileges. Check ESO's Role and binding for `sync-reader`. |
| Consumer reports previous version | Compare ESO conditions with the volume marker and Pod UID | Allow a kubelet sync interval. Mount the directory without `subPath` and reread files. |
| Vault restarts or seals | Inspect restart count, certificate and readiness | The lab has no durable unseal material. Recreate the profile from scratch without importing production data. |

## Diagnose admission

```bash
bash lab.sh k get validatingwebhookconfiguration gatekeeper-validating-webhook-configuration \
  -o json | jq '.webhooks[] | select(.name=="validation.gatekeeper.sh") | {failurePolicy,matchConditions}'
bash lab.sh k get constrainttemplate ledgerrelease
bash lab.sh k get ledgerreleases.constraints.gatekeeper.sh verified-release \
  -o json | jq '.status | {auditTimestamp,totalViolations,violations}'
```

The lab matches requests for the `pods` resource in `ledger`. The relevant validating webhook fails closed. The controller namespace and Calico API objects remain outside that scope. A production deployment needs redundancy, disruption budgets and tests of webhook loss before enforcing on critical applications.

## Respond to an unexpected denial

1. **Confirm the evidence.** Match the request ID, rule name, account, namespace, object and time. The lab's single forbidden read is a deliberate trigger. Outside the lab, check recent releases and similar denials before considering automation.
2. **Check the subject.** Look up the current UID. A new Pod with the old name is a different subject. A token may be used away from its bound Pod. Seek independent confirmation before attribution.
3. **Limit the change.** The lab patches one label and leaves an independent client intact. Verify the caller lacks label-edit permissions. Evaluate existing long-lived connections separately because a fresh-connection test cannot establish their behavior.
4. **Verify availability.** Check both clients, the backend and the network policy inventory. If restoration stopped after a conflict, do not override the preconditions. Inspect the new owner or version first.
5. **Recover and document.** The demonstration restores the label automatically. A real incident requires an authorized release decision, credential rotation when necessary, evidence preservation and a follow-up test. For an inconsistent disposable lab, destroy and rebuild only that profile.

## Diagnose identity and traffic

```bash
bash lab.sh k -n ledger get secretstore internal-vault
bash lab.sh k -n ledger get externalsecret delivered
bash lab.sh k -n vault-lab get certificate vault-server \
  -o json | jq '.status | {revision,notAfter,renewalTime}'
bash lab.sh k -n ledger get pod consumer \
  -o json | jq '{uid:.metadata.uid,restarts:.status.containerStatuses[0].restartCount}'
```

Run the following checks in the mesh profile instead.

```bash
bash lab.sh k -n mesh get pods -o wide
bash lab.sh k -n mesh get endpointslices
bash lab.sh k -n mesh get authorizationpolicies,peerauthentications
bash lab.sh k -n ledger exec plain -c service -- /ledger probe http://backend.mesh.svc.cluster.local:8080/balance
```

A reset on its own could indicate a broken upstream. Confirm a successful edge request before attributing that reset to strict transport policy.

## Cleanup and rollback

Use `bash lab.sh down` while the original Docker context and state directory are available. If cleanup fails, inspect the recorded name and Docker daemon. The wrapper deliberately refuses unexpected names. Do not delete random clusters or run a global Docker prune. A new lab creates new keys, a new registry and a new cluster.

For a regression, reproduce the last passing commit in a fresh working directory. Compare policy scope, image digest, dependency versions and event sequence. Production changes should use a reviewed revert, a previously approved image digest and post-revert positive and negative probes. Keep an owner and expiry date for each exception.

## Before using this design outside a lab

- Replace in-memory Vault with a supported HA deployment, protected unseal process, encrypted backups and verified restore tests. Plan CA rollover, reload and revocation.
- Separate image build, signing, policy administration and deployment. Protect trust roots and reconcile approved digests through reviewed changes.
- Start with a reporting-only policy, inventory violations, grant time-limited exceptions and enforce by namespace after testing. Guard label updates, untrusted Pod creators and powerful service account bindings.
- Ship audit metadata to protected storage. Establish retention, access review, duplicate handling and alert delivery monitoring. Replace file replay with authenticated event delivery.
- Measure p95 latency, error rate, resource consumption, sensor event loss and webhook availability on representative workloads. Record the change budget before rollout.
- Treat the [optional ingress and kernel components](extensions.md) as separate deployments requiring their own tests.
