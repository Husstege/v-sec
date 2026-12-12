set -eu
umask 077
export INVOICE427_DIR="$PWD" INVOICE427_TRIAL="$1" JAVA_HOME="$PWD/jdk"
trial=$INVOICE427_TRIAL
pg="$PWD/pg/usr/lib/postgresql/16/bin/pg_ctl"
kc= kas= pgstarted=
stopkas() {
 if [ -n "$kas" ]; then kill -TERM "$kas" 2>/dev/null || true; wait "$kas" || true; kas=; fi
}
cleanup() {
 stopkas
 if [ -n "$kc" ]; then kill -TERM "$kc" 2>/dev/null || true; wait "$kc" || true; fi
 if [ -n "$pgstarted" ]; then "$pg" -D "$PWD/db" stop -m fast; fi
}
trap cleanup EXIT
"$pg" -D "$PWD/db" -l "$trial/private/postgres.log" -o "-h 127.0.0.1 -k $PWD/pgsock -p 35427" start
pgstarted=yes
keycloak-26.4.0/bin/kc.sh start-dev --http-host=127.0.0.1 --http-port=8888 --http-relative-path=/auth --hostname=http://localhost:8888/auth --features=dpop >"$trial/private/keycloak.log" 2>&1 & kc=$!
waitfor() {
 for i in $(seq 1 60); do if curl -fsS --max-time 2 "$1" >/dev/null 2>&1; then return; fi; sleep 1; done
 return 1
}
waitfor http://localhost:8888/auth/realms/opentdf/.well-known/openid-configuration
(cd "$trial" && python3 issue.py first)
export TASK_APPROVER_PUBLIC_HEX="$(cat "$trial/evidence/trusted-public.hex")"
"$trial/platform-task" start --config-file "$PWD/opentdf.yaml" >"$trial/private/kas.log" 2>&1 & kas=$!
waitfor http://localhost:8080/.well-known/opentdf-configuration
for arm in first second; do
 if [ "$arm" = second ]; then
    test -s "$trial/evidence/first-results.json"
    (cd "$trial" && python3 issue.py second)
 fi
 export INVOICE427_ARM="$arm"
 "$trial/probe" -test.run '^TestInvoice427RecipientComparison$' -test.v > "$trial/evidence/$arm-client.log"
 jq -c '.rows[]|[.grant,.field,.recipient,.plaintext_bytes,.status_matches,.error]' "$trial/evidence/$arm-results.json"
done
