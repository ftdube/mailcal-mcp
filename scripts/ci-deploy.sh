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
  . as $all
  | (.[] | select(.kind == "Deployment")) as $d
  | $d.spec.template.spec as $p
  | $p.containers as $cs
  | def cm(n): [$all[] | select(.kind == "ConfigMap" and .metadata.name == n) | .data // {}] | add // {};
  # The environment as the container receives it: envFrom in order, the
  # last source winning, then env over them. A value this build cannot
  # resolve (a Secret, a field) is "?", so a check on it fails instead of
  # guessing; a Secret may hold either address under its prefix.
  (reduce ($cs[0].envFrom // [])[] as $s ({}; ($s.prefix // "") as $pre
      | if $s.configMapRef then . + (cm($s.configMapRef.name) | with_entries(.key = $pre + .key))
        elif $s.secretRef then . + ([("LISTEN_ADDR", "METRICS_ADDR") | select(startswith($pre)) | {(.): "?"}] | add // {})
        else . end)) as $fromsrc
  | ($fromsrc + ($cs[0].env // [] | map({(.name): (
      if has("value") then .value
      elif .valueFrom.configMapKeyRef then (.valueFrom.configMapKeyRef as $r | cm($r.name)[$r.key] // "?")
      elif has("valueFrom") then "?"
      else "" end)}) | add // {})) as $env
  # Empty counts as unset, as the server reads it; otherwise host:port, the
  # host optional, as net.SplitHostPort reads it, or null.
  | def portof(addr; dflt): (if (addr // "") == "" then dflt else addr end)
      | (capture("^(\\[[^\\[\\]]*\\]|[^\\[\\]:]*):(?<p>[0-9]+)$").p | tonumber | select(. >= 1 and . <= 65535)) // null;
  portof($env.LISTEN_ADDR; ":8000") as $listen
  | portof($env.METRICS_ADDR; ":9090") as $metricsport'

check NFR-DEP-2 '
  (.[] | select(.kind == "Deployment") | .metadata.namespace) as $ns
  | [.[] | select(.kind == "Namespace" and .metadata.name == $ns)] as $n
  | if ($n | length) != 1 then "the Deployment'"'"'s namespace \($ns) is not in the build"
    elif $n[0].metadata.labels["pod-security.kubernetes.io/enforce"] != "restricted"
    then "namespace \($ns) does not enforce restricted" else empty end'

# Everything namespaced lives beside the Deployment, so selectors, claims and
# ConfigMap references resolve to the objects checked here.
check namespace '
  (.[] | select(.kind == "Deployment") | .metadata.namespace) as $ns
  | .[] | select(.kind != "Namespace" and .metadata.namespace != $ns)
  | "\(.kind) \(.metadata.name) is in \(.metadata.namespace), not \($ns)"'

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

# The NetworkPolicy must equal this shape exactly; only the JWKS port is the
# overlay's to choose. Ports are normalised with TCP as the default protocol.
check NFR-DEP-6 '
  def ports: [(.ports // [])[] | {port, protocol: (.protocol // "TCP")}] | sort_by(.port, .protocol);
  def role(r): {namespaceSelector: {matchLabels: {"mailcal-mcp/role": r}}};
  (.[] | select(.kind == "Deployment") | .spec.template.spec.containers[0].ports) as $ports
  | ($ports | map(select(.name == "http")) | .[0].containerPort) as $main
  | ($ports | map(select(.name == "metrics")) | .[0].containerPort) as $metrics
  | (.[] | select(.kind == "NetworkPolicy") | .spec) as $np
  | [($np.ingress // [])[] | {from, ports: ports}] as $in
  | [($np.egress // [])[] | {to, ports: ports}] as $out
  | ([$in[] | select(.from == [role("ingress")] and .ports == [{port: $main, protocol: "TCP"}])] | length) as $ingress
  | ([$in[] | select(.from == [role("monitoring")] and .ports == [{port: $metrics, protocol: "TCP"}])] | length) as $monitoring
  | ([$out[] | select(.to == null and .ports == [{port: 53, protocol: "TCP"}, {port: 53, protocol: "UDP"}])] | length) as $dns
  | ([$out[] | select(.ports == [{port: 443, protocol: "TCP"}] and (.to | length) == 1
      and .to[0].ipBlock.cidr == "0.0.0.0/0"
      and (.to[0].ipBlock.except | sort) == ["10.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16"])] | length) as $https
  | ([$out[] | select((.ports | length) == 1 and .ports[0].protocol == "TCP" and .ports[0].port != null and (.to | length) == 1
      and (.to[0] | del(.namespaceSelector)) == {podSelector: {matchLabels: {"mailcal-mcp/role": "jwks"}}}
      and (.to[0].namespaceSelector // {}) == {})] | length) as $jwks
  | (if ($np.policyTypes | sort) != ["Egress", "Ingress"] then "policyTypes is not Ingress and Egress" else empty end),
    (($np.ingress // []) + ($np.egress // []) | .[].ports[]? | select(has("endPort"))
      | "port \(.port) widened to a range by endPort \(.endPort)"),
    (if ($in | length) != 2 or $ingress != 1 or $monitoring != 1
      then "ingress must be exactly the main port from role ingress and the metrics port from role monitoring, got \($in)" else empty end),
    (if ($out | length) != 3 or $dns != 1 or $https != 1 or $jwks != 1
      then "egress must be exactly DNS on 53, TCP 443 outside the four private and link-local ranges, and one TCP port to role jwks pods, got \($out)" else empty end),
    ((.[] | select(.kind == "Deployment") | .spec.template.metadata.labels // {}) as $pod
      | def selects: . != null and . != {} and (to_entries | all(.value == $pod[.key]));
      (if ($np.podSelector | keys) != ["matchLabels"] or ($np.podSelector.matchLabels | selects | not) then "the NetworkPolicy does not select the pod" else empty end),
      (if (.[] | select(.kind == "Service") | .spec.selector | selects) | not then "the Service does not select the pod" else empty end)),
    (.[] | select(.kind == "Service") | .spec.ports
      | if length != 1 or .[0].port != $main or (.[0].protocol // "TCP") != "TCP" or ((.[0].targetPort == "http" or .[0].targetPort == $main) | not)
        then "the Service must expose the main port \($main) alone over TCP, got \(map({port, targetPort, protocol}))" else empty end)'

check NFR-DEP-7 '
  ([.[] | select(.kind == "ConfigMap") | .metadata.name]) as $cms
  | (.[] | select(.kind == "Deployment") | .spec.template.spec.volumes[]? | select(.configMap) | .configMap.name) as $n
  | if ($cms | index($n)) == null then "policy ConfigMap \($n) is not in the build"
    elif ($n | test("-[a-z0-9]{10}$") | not) then "policy ConfigMap \($n) carries no content hash"
    else empty end'

check NFR-DEP-8 "$defs"'
  | ($p.volumes // [] | map(select(.persistentVolumeClaim)) | .[0]) as $v
  | ($cs[0].volumeMounts // [] | map(select(.name == $v.name)) | .[0].mountPath) as $mp
  | ($cs[0].volumeMounts // [] | map(select(.name == $v.name)) | .[0].readOnly) as $ro
  | (if $mp != ($env.STATE_PATH // "/state") then "state volume is mounted at \($mp), not STATE_PATH" else empty end),
    (if $ro == true then "state volume is mounted read-only" else empty end)'
check NFR-DEP-8 "$defs"'
  | ($p.volumes // [] | map(select(.persistentVolumeClaim)) | .[0].persistentVolumeClaim.claimName) as $claim
  | [$all[] | select(.kind == "PersistentVolumeClaim" and .metadata.name == $claim)] as $pvc
  | if ($pvc | length) != 1 then "state claim \($claim) is not in the build"
    elif $pvc[0].spec.accessModes != ["ReadWriteOnce"] then "PVC \($claim) is not ReadWriteOnce"
    else empty end'

check NFR-DEP-9 "$defs"'
  | ($cs[0].ports // []) as $ports
  | ($ports | map(select(.name == "metrics")) | .[0].containerPort) as $metrics
  | (if ($ports | map(.name) | sort) != ["http", "metrics"] then "want containerPorts http and metrics" else empty end),
    ($d.spec.template.metadata.annotations // {}) as $a
    | (if $a["prometheus.io/scrape"] != "true" or $a["prometheus.io/port"] != ($metrics | tostring)
       then "scrape annotations do not name the metrics port" else empty end),
    (if $cs[0].livenessProbe.httpGet.path != "/health" then "no liveness probe on /health" else empty end),
    (if $cs[0].readinessProbe.httpGet.path != "/health" then "no readiness probe on /health" else empty end),
    ($ports | map(select(.name == "http")) | .[0].containerPort) as $http
    | (if $env.LISTEN_ADDR == "?" or $env.METRICS_ADDR == "?" then "LISTEN_ADDR or METRICS_ADDR may come from a source the build cannot read, such as a Secret"
       elif $listen == null then "LISTEN_ADDR is not host:port"
       elif $http != $listen then "containerPort http is \($http), LISTEN_ADDR port is \($listen)" else empty end),
      (if $env.METRICS_ADDR == "?" then empty
       elif $metricsport == null then "METRICS_ADDR is not host:port"
       elif $metrics != $metricsport then "containerPort metrics is \($metrics), METRICS_ADDR port is \($metricsport)" else empty end),
      (if $listen != null and $listen == $metricsport then "LISTEN_ADDR and METRICS_ADDR share port \($listen), which the server rejects" else empty end),
      ($cs[0] | (.livenessProbe, .readinessProbe) | .httpGet.port
        | select(. != "http" and . != $listen) | "a /health probe targets port \(.), not the main port"),
      ($all[] | select(.kind == "Service") | .spec.ports[] | select(.targetPort != "http" and .targetPort != $listen)
        | "Service targetPort \(.targetPort) is not the main port")'

check NFR-DEP-10 "$defs"'
  | if $env.GOMEMLIMIT != "48MiB" then "GOMEMLIMIT is \($env.GOMEMLIMIT), not 48MiB" else empty end'

[ $err -eq 0 ] && echo "$dir: built, valid and within NFR-DEP"
exit $err
