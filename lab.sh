#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
umask 077
export PATH="$PWD/.tools:$PATH" KUBECONFIG="$PWD/.state/config"
read_name() {
  name=$(cat .state/name)
  [[ "$name" =~ ^ledger-[a-f0-9]{12}$ ]] || { echo 'Unexpected cluster name';exit 1; }
}
apply_chart() {
  local chart=$1 ns=$2
  shift 2
  helm install "$chart" ".tools/$chart.tgz" -n "$ns" --wait --create-namespace --timeout 6m "$@"
}
case ${1:-} in
  check)
    mkdir -p build
    test -z "$(gofmt -l *.go)"
    go vet ./...
    go test -race -count=1 -v ./...
    python3 -m unittest -v
    for chart in gatekeeper external-secrets cert-manager policy-controller;do
      helm template "$chart" ".tools/$chart.tgz" --kube-version 1.35.8 --namespace "$chart" >/dev/null
    done
    helm template falco .tools/falco.tgz -f controls/falco-kernel.yaml --kube-version 1.35.8 -n falco >build/falco-kernel.yaml
    helm template tracee .tools/tracee.tgz -f controls/tracee.yaml --kube-version 1.35.8 -n tracee >build/tracee.yaml
    grep -q 'kind: DaemonSet' build/falco-kernel.yaml
    grep -q 'kind: DaemonSet' build/tracee.yaml
    istioctl validate -f controls/mesh.yaml -f controls/authorization.yaml
    ;;
  up)
    profile=${2:?Choose governance, mesh or identity}
    case "$profile" in governance|mesh|identity) ;; *) exit 2 ;; esac
    docker info >/dev/null
    mkdir -p build
    CGO_ENABLED=0 go build -trimpath -o build/ledger .
    mkdir .state || { echo 'A lab already exists. Inspect .state/name before cleanup.';exit 1; }
    name="ledger-$(openssl rand -hex 6)"
    echo "$name" >.state/name
    echo "$profile" >.state/profile
    rm -f build/{trivy.json,sbom.cdx.json,signature.json,kube-bench.json,compliance.jsonl}
    printf '## Ledger · %s\n\n| Control | Evidence |\n|---|---|\n' "$profile" >build/results.md
    python3 -c 'import json,support; print(json.dumps(support.kind_config()))' >.state/cluster.json
    kind create cluster --name "$name" --config .state/cluster.json --kubeconfig "$KUBECONFIG" \
      --image kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0
    python3 -c 'import json,calico,pathlib;print(json.dumps(calico.calico(pathlib.Path(".tools/calico.yaml").read_bytes(),"10.244.0.0/16")))' >.state/calico.json
    kubectl apply --server-side -f .state/calico.json >/dev/null
    kubectl -n kube-system rollout status ds/calico-node --timeout=360s
    kubectl wait nodes --all --for=condition=Ready --timeout=180s
    kubectl -n kube-system rollout status deploy/coredns --timeout=180s
    kubectl apply -f controls/access.yaml
    if [[ $profile == governance ]]; then
      bash release.sh
      # A cluster-wide fail-closed webhook can block Calico IP allocation for its own Pods.
      apply_chart gatekeeper gatekeeper-system --set replicas=1 --set auditInterval=12 \
        --set validatingWebhookFailurePolicy=Fail \
        --set 'validatingWebhookMatchConditions[0].name=ledger-pods' \
        --set-string 'validatingWebhookMatchConditions[0].expression=request.namespace == "ledger" && request.resource.resource == "pods"'
    else
      image="ledger.local/api:rev-${name#ledger-}"
      echo "$image" >.state/image
      docker build -t "$image" .
      kind load docker-image "$image" --name "$name"
      if [[ $profile == mesh ]]; then
        istioctl install -y --set profile=minimal --readiness-timeout=300s
      else
        apply_chart cert-manager cert-manager --set crds.enabled=true
        apply_chart external-secrets external-secrets --set scopedRBAC=true --set scopedNamespace=ledger --set rbac.serviceAccountTokenCreate=false
      fi
    fi
    ;;
  verify)
    read_name
    python3 -c 'from support import guard;guard()'
    case $(cat .state/profile) in
      governance)
        python3 -u -c 'from governance import run_governance;run_governance()'
        python3 -u demo.py
        ;;
      identity) python3 -u -c 'from identity import run_identity;run_identity(open(".state/image").read().strip())' ;;
      mesh) python3 -u -c 'from mesh import run_mesh;run_mesh(open(".state/image").read().strip())' ;;
      *) exit 2 ;;
    esac
    ;;
  demo|monitor)
    read_name
    command=$1
    shift
    python3 -u "$command.py" "$@"
    ;;
  sensors)
    read_name
    python3 -c 'from support import guard;guard()'
    apply_chart falco falco -f controls/falco-kernel.yaml
    apply_chart tracee tracee -f controls/tracee.yaml
    kubectl apply -f controls/tracee-policy.yaml
    ;;
  k)
    read_name
    shift
    exec kubectl --context "kind-$name" "$@"
    ;;
  down)
    [[ -f .state/name ]] || exit 0
    read_name
    kind delete cluster --name "$name" --kubeconfig "$KUBECONFIG"
    if docker inspect "$name-registry" >/dev/null 2>&1;then docker stop "$name-registry" >/dev/null;fi
    if [[ -s .state/image ]];then
      image=$(cat .state/image)
      if [[ "$image" =~ ^(localhost:[0-9]+/ledger/api:candidate|ledger\.local/api:rev-[0-9a-f]{12})$ ]];then
        docker image rm "$image" >/dev/null || true
      fi
    fi
    rm -f .state/{config,name,image,profile,approved,cluster.json,calico.json,registry,hosts.toml,rejected,pull.log,events.jsonl,tls.crt,release.key,release.pub,untrusted.key,untrusted.pub}
    rmdir .state
    ;;
  *) echo 'Usage: bash lab.sh check | up governance|identity|mesh | verify | demo | monitor | k ... | sensors | down';exit 2 ;;
esac
