set -eu
ot() { bin/otdfctl --host http://localhost:8080 --with-client-creds-file admin-creds.json "$@"; }
ns=$(ot policy attributes namespaces create -n invoice427.test --json | tee evidence/namespace.json | jq -er .id)
attr=$(ot policy attributes create --namespace "$ns" -n field -r ANY_OF --json | tee evidence/attribute.json | jq -er .id)
for f in status amount iban; do
 ot policy attributes values create --attribute-id "$attr" -v "$f" --json > "evidence/$f-policy.json"
 value=$(jq -er .fqn "evidence/$f-policy.json")
 case "$f" in status) plaintext=SETTLED;; amount) plaintext='EUR 100.00';; iban) plaintext=TEST-IBAN-427;; esac
 printf %s "$plaintext" | ot encrypt --attr "$value" --out "$f.tdf"
done
condition='[{"condition_groups":[{"conditions":[{"operator":1,"subject_external_values":["grok-427"],"subject_external_selector_value":".clientId"}],"boolean_operator":2}]}]'
ot policy subject-mappings create --action read -a "$(jq -er .id evidence/status-policy.json)" --subject-condition-set-new "$condition" --json > evidence/mapping.json
