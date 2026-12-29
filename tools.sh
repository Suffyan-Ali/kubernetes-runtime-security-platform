#!/usr/bin/env bash
# Download verified Linux x86-64 tools without changing the host installation.
set -euo pipefail
cd "$(dirname "$0")"
[[ $(uname -sm) == "Linux x86_64" ]] || { echo "Expected Linux x86_64"; exit 1; }
umask 077
mkdir -p .tools/bench
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
download() {
  curl -fsSL --retry 3 --max-time 180 "$1" -o "$tmp/archive"
  echo "$2  $tmp/archive" | sha256sum -c -
}
download https://github.com/kubernetes-sigs/kind/releases/download/v0.33.0/kind-linux-amd64 \
  aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d
install -m 0755 "$tmp/archive" .tools/kind
download https://dl.k8s.io/release/v1.35.8/bin/linux/amd64/kubectl \
  874d5e72dbb819f43cff16bcd1e4f8bac5b7f2361fe1e55049b0a6c676fb0cbf
install -m 0755 "$tmp/archive" .tools/kubectl
download https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
tar xzf "$tmp/archive" -C .tools trivy
download https://github.com/aquasecurity/kube-bench/releases/download/v0.17.0/kube-bench_0.17.0_linux_amd64.tar.gz \
  6cdba6e4a191beca209270b4ff8d4f49405a865532b648f29c3b97ab110567ff
tar xzf "$tmp/archive" -C .tools/bench kube-bench cfg
download https://download.falco.org/packages/bin/x86_64/falco-0.45.2-x86_64.tar.gz \
  b2e9961e51601095765c6c644329673e6af2f06c02357d0e77da0f680e4910da
tar xzf "$tmp/archive" --strip-components=3 -C .tools falco-0.45.2-x86_64/usr/bin/falco
# Anonymous pull of the linux/amd64 layer from the Falco k8saudit 0.18.0 OCI release.
repo=falcosecurity/plugins/plugin/k8saudit
digest=180046ef8a1cf49fb042d86a51dc2a01e1fd19cc9b31a469bcca2272c2e0abcb
bearer=$(curl -fsSL --retry 3 --max-time 40 "https://ghcr.io/token?service=ghcr.io&scope=repository:$repo:pull" | jq -er .token)
printf 'Authorization: Bearer %s\n' "$bearer" | curl -fsSL --retry 3 --max-time 120 --header @- \
  "https://ghcr.io/v2/$repo/blobs/sha256:$digest" -o "$tmp/plugin"
unset bearer
echo "$digest  $tmp/plugin" | sha256sum -c -
tar xzf "$tmp/plugin" -C .tools libk8saudit.so

download https://get.helm.sh/helm-v3.19.2-linux-amd64.tar.gz 2114c9dea2844dce6d0ee2d792a9aae846be8cf53d5b19dc2988b5a0e8fec26e
tar xzf "$tmp/archive" -C .tools --strip-components=1 linux-amd64/helm
download https://raw.githubusercontent.com/projectcalico/calico/v3.33.1/manifests/calico.yaml 3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
install -m 0600 "$tmp/archive" .tools/calico.yaml
download https://github.com/istio/istio/releases/download/1.32.2/istioctl-1.32.2-linux-amd64.tar.gz c227513cc33f90c84c303d50642eee987c3a9081a1a07ed8a989625503abc9e1
tar xzf "$tmp/archive" -C .tools istioctl
download https://open-policy-agent.github.io/gatekeeper/charts/gatekeeper-3.24.0.tgz f27fd9b217c8f6743418acbd9f6d5e9940c8f4d56791370b627e7cc71966c28b
install -m 0700 "$tmp/archive" .tools/gatekeeper.tgz
download https://charts.jetstack.io/charts/cert-manager-v1.22.0.tgz 32282a777ad6a5719960dc9792877520bfa209dd5344e27f642860f28bd19301
install -m 0700 "$tmp/archive" .tools/cert-manager.tgz
download https://github.com/external-secrets/external-secrets/releases/download/helm-chart-3.0.0/external-secrets-3.0.0.tgz 94fd12937d82a2c26b809b1bf4b1d1425f89ee10d9e9ff420d45891f3cbed56a
install -m 0700 "$tmp/archive" .tools/external-secrets.tgz
download https://github.com/falcosecurity/charts/releases/download/falco-9.2.2/falco-9.2.2.tgz b8a1aa984c3d513ab1639be760e6a07a9eb203d4da77a45a1512d382b6d3687d
install -m 0700 "$tmp/archive" .tools/falco.tgz
download https://github.com/aquasecurity/helm-charts/releases/download/tracee-0.24.1/tracee-0.24.1.tgz 5a186932bfedae1bddc1f7ae0f33152e7b782530ee8112652c0df32f4f1e378d
install -m 0700 "$tmp/archive" .tools/tracee.tgz
download https://github.com/sigstore/helm-charts/releases/download/policy-controller-0.10.8/policy-controller-0.10.8.tgz 71ecc9f1168dd7ad04b2f7456c2d492b5ca3e09a31883bb71f6369213ceeb814
install -m 0700 "$tmp/archive" .tools/policy-controller.tgz
download https://github.com/sigstore/cosign/releases/download/v2.6.2/cosign-linux-amd64 d437b8f0d30f5dec169337607fcfa0238de1348503e175f1bb5b94330b1ee409
install -m 0700 "$tmp/archive" .tools/cosign
