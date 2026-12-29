#!/usr/bin/env bash
# Ephemeral registry and keys for the disposable governance cluster only.
set -euo pipefail
umask 077
name=$(cat .state/name)
[[ "$name" =~ ^ledger-[a-f0-9]{12}$ ]]
registry="$name-registry"
node="$name-control-plane"
docker run -d --rm --name "$registry" --network kind -p 127.0.0.1::5000 \
  registry:2@sha256:a3d8aaa63ed8681a604f1dea0aa03f100d5895b6a58ace528858a7b332415373 > .state/registry
port=$(docker port "$registry" 5000/tcp | cut -d: -f2)
address="localhost:$port"
repo="$address/ledger/api"
candidate="$repo:candidate"
docker build -t "$candidate" .
printf '%s' "$candidate" > .state/image
id=$(docker image inspect "$candidate" --format '{{.Id}}')
trivy image --image-src docker --scanners vuln --severity HIGH,CRITICAL --exit-code 1 \
  --no-progress --format json --output build/trivy.json "$candidate"
jq -e --arg id "$id" '.Metadata.ImageID==$id and any(.Results[]; .Type=="gobinary")' build/trivy.json >/dev/null
trivy image --image-src docker --scanners vuln --skip-db-update --format cyclonedx --output build/sbom.cdx.json "$candidate"
jq -e '.bomFormat=="CycloneDX" and (.components|length)>0' build/sbom.cdx.json >/dev/null
docker push "$candidate"
ref=$(docker image inspect "$candidate" --format '{{index .RepoDigests 0}}')
[[ "$ref" == "$repo@sha256:"* && "$(docker image inspect "$ref" --format '{{.Id}}')" == "$id" ]]
export COSIGN_PASSWORD
COSIGN_PASSWORD=$(openssl rand -hex 20)
cosign generate-key-pair --output-key-prefix .state/release
cosign generate-key-pair --output-key-prefix .state/untrusted
cosign sign --yes --key .state/release.key --tlog-upload=false --allow-insecure-registry "$ref"
cosign verify --key .state/release.pub --insecure-ignore-tlog --allow-insecure-registry "$ref" >build/signature.json
jq -e --arg digest "${ref##*@}" 'any(.[]; .critical.image["docker-manifest-digest"]==$digest)' build/signature.json >/dev/null
if cosign verify --key .state/untrusted.pub --insecure-ignore-tlog --allow-insecure-registry "$ref" > /dev/null 2> .state/rejected; then
  echo 'Unexpected signer accepted'; exit 1
fi
grep -Eqi 'no matching signatures|invalid signature|verification failed' .state/rejected
rm -f .state/{release,untrusted}.key
unset COSIGN_PASSWORD
# Resolve the host's loopback registry through its private Docker network alias.
dir="/etc/containerd/certs.d/$address"
docker exec "$node" mkdir -p "$dir"
printf 'server = "http://%s:5000"\n' "$registry" >.state/hosts.toml
docker cp .state/hosts.toml "$node:$dir/hosts.toml"
docker exec "$node" ctr -n k8s.io images pull --hosts-dir /etc/containerd/certs.d "$ref" >.state/pull.log
docker exec "$node" crictl inspecti "$ref" >/dev/null
printf '%s' "$ref" >.state/approved
echo "Verified and promoted $ref"
