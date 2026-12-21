#!/usr/bin/env bash
# BRD: NFR-DEP-1, NFR-DEP-3, NFR-DEP-6 (verified by scripts/test-checks.sh)
#
# Builds a kustomization offline under the default load restrictions,
# validates it against the Kubernetes schemas, and asserts the deployment
# requirements over the built output, so an overlay that breaks one fails too.
#
# Usage: ci-deploy.sh [DIR]   (default: deploy)
# Tools: kustomize, kubeconform, yq (mikefarah) and jq, or set KUSTOMIZE,
# KUBECONFORM and YQ to their paths.
set -euo pipefail

dir=${1:-deploy}
kustomize=${KUSTOMIZE:-kustomize}
kubeconform=${KUBECONFORM:-kubeconform}
yq=${YQ:-yq}

[ -d "$dir" ] || { echo "::error::$dir is not a directory"; exit 1; }

# No remote base, resource or component: the build must not need the network.
remote=
while IFS= read -r -d '' k; do
  for ref in $("$yq" '(.resources // []) + (.components // []) + (.bases // []) | .[]' "$k"); do
    case $ref in
      *://*|git@*|github.com/*) remote="$remote$k: $ref"$'\n' ;;
    esac
  done
done < <(find "$dir" -name 'kustomization.y*ml' -print0)
if [ -n "$remote" ]; then
  echo "::error::remote reference in a kustomization:"; printf '%s' "$remote"; exit 1
fi

out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

"$kustomize" build "$dir" > "$out/built.yaml"
[ -s "$out/built.yaml" ] || { echo "::error::$dir builds to nothing"; exit 1; }
"$kubeconform" -strict -summary "$out/built.yaml"
"$yq" ea -o=json '[.]' "$out/built.yaml" > "$out/built.json"

# Each check prints one line per violation; an empty result passes.
check() { # check NAME JQ-PROGRAM
  local msgs
  msgs=$(jq -r "$2" "$out/built.json")
  if [ -n "$msgs" ]; then
    while IFS= read -r m; do echo "::error::$1: $m"; done <<< "$msgs"
    err=1
  fi
}
err=0

check parse '
  def one(k): [.[] | select(.kind == k)] | length;
  (if one("Deployment") != 1 then "want one Deployment, got \(one("Deployment"))" else empty end),
  (if one("NetworkPolicy") != 1 then "want one NetworkPolicy, got \(one("NetworkPolicy"))" else empty end),
  (if one("Service") != 1 then "want one Service, got \(one("Service"))" else empty end),
  (if one("Namespace") != 1 then "want one Namespace, got \(one("Namespace"))" else empty end)'
if [ $err -ne 0 ]; then exit 1; fi

# Shared definitions over the one Deployment.
defs='
  (.[] | select(.kind == "Deployment")) as $d
  | $d.spec.template.spec as $p
  | $p.containers as $cs
  | ($cs[0].env // [] | map({(.name): .value}) | add // {}) as $env'

check NFR-DEP-2 '.[] | select(.kind == "Namespace")
  | if .metadata.labels["pod-security.kubernetes.io/enforce"] != "restricted"
    then "namespace \(.metadata.name) does not enforce restricted" else empty end'

check NFR-DEP-3 "$defs"'
  | (if ($cs | length) != 1 then "want one container" else empty end),
    (if $p.automountServiceAccountToken != false then "service-account token is mounted" else empty end),
    (if $p.securityContext.fsGroup != 65532 then "fsGroup is not 65532" else empty end),
    (if $p.securityContext.fsGroupChangePolicy != "OnRootMismatch" then "fsGroupChangePolicy is not OnRootMismatch" else empty end),
    ($cs[] | (.securityContext // {}) as $c
      | (if $c.readOnlyRootFilesystem != true then "\(.name): root filesystem is writable" else empty end),
        (if ($c.runAsUser // $p.securityContext.runAsUser) != 65532 then "\(.name): user is not 65532" else empty end),
        (if ($c.runAsGroup // $p.securityContext.runAsGroup) != 65532 then "\(.name): group is not 65532" else empty end)),
    (($p.volumes // []) as $v
      | if ($v | length) != 2
          or ([$v[] | select(.persistentVolumeClaim)] | length) != 1
          or ([$v[] | select(.configMap)] | length) != 1
        then "want exactly the state PVC and the policy ConfigMap as volumes, got \([$v[].name])" else empty end),
    (($p.volumes // [] | map(select(.configMap)) | .[0].name) as $pol
      | ($cs[0].volumeMounts // [] | map(select(.name == $pol)) | .[0]) as $m
      | if $m == null then "policy volume not mounted"
        elif $m.readOnly != true then "policy volume is writable"
        elif (($env.POLICY_PATH // "") | sub("/[^/]*$"; "")) != ($m.mountPath | sub("/$"; ""))
          then "policy is mounted at \($m.mountPath), not POLICY_PATH'"'"'s directory"
        else empty end)'

check NFR-DEP-4 "$defs"'
  | $cs[0].resources as $r
  | (if $r.requests.memory != "16Mi" then "memory request is \($r.requests.memory), not 16Mi" else empty end),
    (if $r.limits.memory != "64Mi" then "memory limit is \($r.limits.memory), not 64Mi" else empty end)'

check NFR-DEP-5 "$defs"'
  | (if $d.spec.replicas != 1 then "replicas is \($d.spec.replicas), not 1" else empty end),
    (if $d.spec.strategy.type != "Recreate" then "strategy is not Recreate" else empty end)'

check NFR-DEP-6 '
  (.[] | select(.kind == "Deployment") | .spec.template.spec.containers[0].ports) as $ports
  | ($ports | map(select(.name == "http")) | .[0].containerPort) as $main
  | ($ports | map(select(.name == "metrics")) | .[0].containerPort) as $metrics
  | (.[] | select(.kind == "NetworkPolicy") | .spec) as $np
  | (if ($np.policyTypes | sort) != ["Egress", "Ingress"] then "policyTypes is not Ingress and Egress" else empty end),
    ([$np.ingress[]? | .ports[]?.port] | unique) as $in
    | (if $in != ([$main, $metrics] | unique) then "ingress ports are \($in), want \([$main, $metrics])" else empty end),
    ($np.ingress[]? | select(any(.ports[]?; .port == $main) and (.from // [] | length) == 0) | "main port open to every source"),
    ($np.ingress[]? | select(any(.ports[]?; .port == $metrics) and (.from // [] | length) == 0) | "metrics port open to every source"),
    ($np.egress[]? | select((.ports // []) | length == 0) | "an egress rule allows every port"),
    ($np.egress[]? | select(.to != null) | .to[] | select(.ipBlock)
      | select((.ipBlock.except // []) | sort != ["10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"])
      | "ipBlock \(.ipBlock.cidr) does not except exactly the four private and link-local ranges"),
    ($np.egress[]? | select(.to != null) | .to[] | select(.ipBlock == null and .podSelector == null)
      | "an egress peer is not limited to selected pods"),
    ($np.egress[]? | select(.to == null) | .ports[] | select(.port != 53) | "port \(.port) open to every destination"),
    (.[] | select(.kind == "Service") | .spec.ports
      | if length != 1 or ((.[0].targetPort == "http" or .[0].targetPort == $main) | not)
        then "the Service exposes \(map(.targetPort)), not the main port alone" else empty end)'

check NFR-DEP-7 '
  ([.[] | select(.kind == "ConfigMap") | .metadata.name]) as $cms
  | (.[] | select(.kind == "Deployment") | .spec.template.spec.volumes[]? | select(.configMap) | .configMap.name) as $n
  | if ($cms | index($n)) == null then "policy ConfigMap \($n) is not in the build"
    elif ($n | test("-[a-z0-9]{10}$") | not) then "policy ConfigMap \($n) carries no content hash"
    else empty end'

check NFR-DEP-8 "$defs"'
  | ($p.volumes // [] | map(select(.persistentVolumeClaim)) | .[0]) as $v
  | ($cs[0].volumeMounts // [] | map(select(.name == $v.name)) | .[0].mountPath) as $mp
  | (if $mp != ($env.STATE_PATH // "/state") then "state volume is mounted at \($mp), not STATE_PATH" else empty end)'
check NFR-DEP-8 '
  .[] | select(.kind == "PersistentVolumeClaim")
  | if .spec.accessModes != ["ReadWriteOnce"] then "PVC \(.metadata.name) is not ReadWriteOnce" else empty end'

check NFR-DEP-9 "$defs"'
  | ($cs[0].ports // []) as $ports
  | ($ports | map(select(.name == "metrics")) | .[0].containerPort) as $metrics
  | (if ($ports | map(.name) | sort) != ["http", "metrics"] then "want containerPorts http and metrics" else empty end),
    ($d.spec.template.metadata.annotations // {}) as $a
    | (if $a["prometheus.io/scrape"] != "true" or $a["prometheus.io/port"] != ($metrics | tostring)
       then "scrape annotations do not name the metrics port" else empty end),
    (if $cs[0].livenessProbe.httpGet.path != "/health" then "no liveness probe on /health" else empty end),
    (if $cs[0].readinessProbe.httpGet.path != "/health" then "no readiness probe on /health" else empty end)'

check NFR-DEP-10 "$defs"'
  | if $env.GOMEMLIMIT != "48MiB" then "GOMEMLIMIT is \($env.GOMEMLIMIT), not 48MiB" else empty end'

[ $err -eq 0 ] && echo "$dir: built, valid and within NFR-DEP"
exit $err
