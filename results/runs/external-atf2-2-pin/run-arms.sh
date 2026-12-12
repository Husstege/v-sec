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
for arm in stock pinned missing; do
 export INVOICE427_ARM="$arm"
 unset INVOICE427_ALLOWED_SPKI_SHA256
 binary="$trial/platform-pinned"
 if [ "$arm" = stock ]; then binary="$PWD/bin/platform"; fi
 if [ "$arm" = pinned ]; then export INVOICE427_ALLOWED_SPKI_SHA256="$(cat "$trial/evidence/allowed.sha256")"; fi
 "$binary" start --config-file "$PWD/opentdf.yaml" >"$trial/private/$arm.log" 2>&1 & kas=$!
 waitfor http://localhost:8080/.well-known/opentdf-configuration
 "$trial/probe" -test.run '^TestInvoice427RecipientComparison$' -test.v > "$trial/evidence/$arm-client.log"
 stopkas
 jq -c '.rows[]|[.field,.recipient,.plaintext_bytes,.status_matches]' "$trial/evidence/$arm-results.json"
done
