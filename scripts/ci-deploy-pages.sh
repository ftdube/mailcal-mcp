#!/usr/bin/env bash
# BRD: NFR-DEP-11, NFR-DEP-12 (verified by scripts/test-checks.sh)
#
# ci-deploy.sh's counterpart for deploy/pages: builds the kustomization offline,
# validates it against the Kubernetes schemas, and asserts that the pages pod
# holds nothing and can reach nothing, so an overlay that breaks it fails too.
#
# Usage: ci-deploy-pages.sh [DIR]   (default: deploy/pages)
# Tools: kustomize, kubeconform, yq (mikefarah) and jq, or set KUSTOMIZE,
# KUBECONFORM and YQ to their paths.
set -euo pipefail

dir=${1:-deploy/pages}
kustomize=${KUSTOMIZE:-kustomize}
kubeconform=${KUBECONFORM:-kubeconform}
yq=${YQ:-yq}

[ -d "$dir" ] || { echo "::error::$dir is not a directory"; exit 1; }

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

check() { # check NAME JQ-PROGRAM
  local msgs
  msgs=$(jq -r "$2" "$out/built.json")
  if [ -n "$msgs" ]; then
    while IFS= read -r m; do echo "::error::$1: $m"; done <<< "$msgs"
    err=1
  fi
}
err=0

# The server's own objects may sit in the same build (an overlay of both
# bases); only the pages' are checked here, by their name.
name=mailcal-mcp-pages
check parse '
  def one(k): [.[] | select(.kind == k and .metadata.name == "'$name'")] | length;
  (if one("Deployment") != 1 then "want one Deployment '$name', got \(one("Deployment"))" else empty end),
  (if one("NetworkPolicy") != 1 then "want one NetworkPolicy '$name', got \(one("NetworkPolicy"))" else empty end),
  (if one("Service") != 1 then "want one Service '$name', got \(one("Service"))" else empty end)'
if [ $err -ne 0 ]; then exit 1; fi

defs='
  . as $all
  | (.[] | select(.kind == "Deployment" and .metadata.name == "'$name'")) as $d
  | $d.spec.template.spec as $p
  | $p.containers as $cs
  | ($d.spec.template.metadata.labels // {}) as $pod
  | (.[] | select(.kind == "NetworkPolicy" and .metadata.name == "'$name'") | .spec) as $np
  | (.[] | select(.kind == "Service" and .metadata.name == "'$name'")) as $svc
  | ($cs[0].ports // [] | map(select(.name == "http")) | .[0].containerPort) as $http
  | def selects: . != null and . != {} and (to_entries | all(.value == $pod[.key])); .'

# The pod holds nothing: no Secret, no volume, no token, no root, no writes.
check NFR-DEP-11 "$defs"'
  | (if ($cs | length) != 1 then "want one container" else empty end),
    (if ($p.initContainers // []) != [] or ($p.ephemeralContainers // []) != [] then "init or ephemeral containers" else empty end),
    (if $cs[0].command != ["/mailcal-mcp-pages"] or ($cs[0].args // []) != [] then "the container does not run /mailcal-mcp-pages alone, got \($cs[0].command) \($cs[0].args)" else empty end),
    (if $p.automountServiceAccountToken != false then "service-account token is mounted" else empty end),
    # The server'"'"'s image, whatever an overlay pins it to: with the server in
    # the build, the same reference; alone, the base'"'"'s name.
    ([$all[] | select(.kind == "Deployment" and .metadata.name == "mailcal-mcp") | .spec.template.spec.containers[0].image] | .[0]) as $server
    | (if $server != null and $cs[0].image != $server then "the image \($cs[0].image) is not the server'"'"'s \($server)"
       elif $server == null and ($cs[0].image | test("(^|/)mailcal-mcp([:@]|$)") | not) then "the image \($cs[0].image) is not mailcal-mcp"
       else empty end),
    (if ($p.volumes // []) != [] or ($cs[0].volumeMounts // []) != [] then "the pod has volumes" else empty end),
    (if ($cs[0].envFrom // []) != [] then "the container takes envFrom" else empty end),
    ($cs[0].env // [] | .[] | select(has("valueFrom")) | "env \(.name) comes from \(.valueFrom | keys)"),
    ($cs[0].securityContext // {}) as $c
    | (if $c.readOnlyRootFilesystem != true then "root filesystem is writable" else empty end),
      (if $c.allowPrivilegeEscalation != false then "privilege escalation allowed" else empty end),
      (if ($c.capabilities.drop // []) != ["ALL"] or ($c.capabilities.add // []) != [] then "capabilities not dropped" else empty end),
      (if ($c.runAsUser // $p.securityContext.runAsUser) != 65532 then "user is not 65532" else empty end),
      (if ($c.runAsGroup // $p.securityContext.runAsGroup) != 65532 then "group is not 65532" else empty end),
    (if $p.hostNetwork == true or $p.hostPID == true or $p.hostIPC == true then "host namespaces shared" else empty end),
    (if ($cs[0].resources.limits.memory // null) == null then "no memory limit" else empty end),
    (($cs[0].env // [] | map({(.name): .value}) | add // {}).LISTEN_ADDR // ":8080") as $addr
    # Every interface: the Service and the probes reach the pod by its IP.
    | (if ($addr | test("^(0\\.0\\.0\\.0|\\[::\\])?:[0-9]+$") | not) or ($addr | sub("^.*:"; "") | tonumber) != $http
       then "LISTEN_ADDR \($addr) is not every interface at containerPort http \($http)" else empty end),
    ($cs[0] | (.livenessProbe, .readinessProbe) | select(.httpGet.path != "/" or (.httpGet.port != "http" and .httpGet.port != $http))
      | "a probe is not on / at the http port"),
    (if $pod["app.kubernetes.io/name"] == "mailcal-mcp" then "the pod carries the server'"'"'s name label, so its NetworkPolicy and Service would select it" else empty end)'

# The pod reaches nothing and is reached only from the ingress namespace.
check NFR-DEP-12 "$defs"'
  | def ports: [(.ports // [])[] | {port, protocol: (.protocol // "TCP")}];
    def role(r): {namespaceSelector: {matchLabels: {"mailcal-mcp/role": r}}};
    # A policy or Service in another namespace protects or serves nothing here.
    ($all[] | select((.kind == "NetworkPolicy" or .kind == "Service") and .metadata.name == "'$name'"
        and .metadata.namespace != $d.metadata.namespace)
      | "\(.kind) \(.metadata.name) is in \(.metadata.namespace), not the Deployment'"'"'s \($d.metadata.namespace)"),
    # Policies add up: any other one selecting the pod could open what this
    # one closes, so none may.
    ([$all[] | select(.kind == "NetworkPolicy" and .metadata.name != "'$name'"
        and (.metadata.namespace // $d.metadata.namespace) == $d.metadata.namespace)
      | select(.spec.podSelector as $s | ($s.matchExpressions // []) != [] or (($s.matchLabels // {}) | to_entries | all(.value == $pod[.key])))
      | "NetworkPolicy \(.metadata.name) also selects the pod"] | .[]),
    (if ($np.policyTypes | sort) != ["Egress", "Ingress"] then "policyTypes is not Ingress and Egress" else empty end),
    (if ($np.egress // []) != [] then "egress is allowed: \($np.egress)" else empty end),
    ([($np.ingress // [])[] | {from, ports: ports}]) as $in
    | (if $in != [{from: [role("ingress")], ports: [{port: $http, protocol: "TCP"}]}]
       then "ingress must be exactly the http port \($http) from role ingress, got \($in)" else empty end),
    (($np.ingress // [])[] | .ports[]? | select(has("endPort")) | "port \(.port) widened to a range by endPort \(.endPort)"),
    (if ($np.podSelector | keys) != ["matchLabels"] or ($np.podSelector.matchLabels | selects | not) then "the NetworkPolicy does not select the pod" else empty end),
    (if ($svc.spec.selector | selects) | not then "the Service does not select the pod" else empty end),
    ($svc.spec.ports | if length != 1 or .[0].port != $http or (.[0].protocol // "TCP") != "TCP" or ((.[0].targetPort == "http" or .[0].targetPort == $http) | not)
      then "the Service must expose the http port \($http) alone, as port \($http) over TCP, got \(map({port, targetPort, protocol}))" else empty end)'

[ $err -eq 0 ] && echo "$dir: built, valid and within NFR-DEP-11 and NFR-DEP-12"
exit $err
