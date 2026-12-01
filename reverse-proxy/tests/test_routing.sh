#!/usr/bin/env bash
# Integration test for the reverse-proxy image: checks that nginx routes
# enabled, disabled and unknown domains correctly.
#
# Usage: reverse-proxy/tests/test_routing.sh [image]   (default: builds rpm-rp-test)
set -uo pipefail

IMAGE="${1:-}"
CONTAINER="rpm-routing-test-$$"
WORK="$(mktemp -d)"
FAILURES=0

cleanup() {
    docker rm -f "$CONTAINER" > /dev/null 2>&1
    rm -rf "$WORK"
}
trap cleanup EXIT

if [ -z "$IMAGE" ]; then
    IMAGE="rpm-rp-test"
    echo "Building $IMAGE..."
    docker build -q -t "$IMAGE" "$(dirname "$0")/.." > /dev/null || exit 1
fi

# ── Fixtures ──────────────────────────────────────────────────────────
# Mimics what the web manager writes: two enabled confs (each with its own
# certificate and the shared $connection_upgrade map) and one disabled conf.
mkdir -p "$WORK/conf.d" "$WORK/certs"
for domain in enabled.test other.test disabled.test; do
    openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj "/CN=$domain" \
        -keyout "$WORK/certs/$domain.key" -out "$WORK/certs/$domain.crt" 2> /dev/null
done

for domain in enabled.test other.test; do
    cat > "$WORK/conf.d/$domain.conf" <<EOF
map \$http_upgrade \$connection_upgrade {
    default upgrade;
    '' close;
}
server {
    listen 80;
    server_name $domain;

    location ^~ /.well-known/acme-challenge/ {
        root /etc/nginx/certs/acme-challenge;
        default_type text/plain;
    }
    location / {
        return 301 https://\$host\$request_uri;
    }
}
server {
    listen 443 ssl;
    ssl_certificate /etc/nginx/certs/$domain.crt;
    ssl_certificate_key /etc/nginx/certs/$domain.key;
    server_name $domain;
    location / { return 200 "backend $domain"; }
}
EOF
done
mv "$WORK/conf.d/other.test.conf" "$WORK/conf.d/disabled.test.conf.disabled"
sed -i 's/other\.test/disabled.test/g' "$WORK/conf.d/disabled.test.conf.disabled"

cat > "$WORK/conf.d/disabled.unavailable" <<'EOF'
# disabled.test (disabled)
server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/nginx/certs/disabled.test.crt;
    ssl_certificate_key /etc/nginx/certs/disabled.test.key;
    server_name disabled.test;
    include /etc/nginx/unavailable.inc;
}
EOF
# Let's Encrypt HTTP-01 challenge file, as certbot --webroot writes it
mkdir -p "$WORK/certs/acme-challenge/.well-known/acme-challenge"
echo "token-content" > "$WORK/certs/acme-challenge/.well-known/acme-challenge/token123"

# Create-form options: no HTTPS redirect, basic auth (hash from
# `openssl passwd -6`, like the web manager), IP allowlist, upload limit
# and WebSocket headers.
openssl req -x509 -nodes -newkey rsa:2048 -days 1 -subj "/CN=options.test" \
    -keyout "$WORK/certs/options.test.key" -out "$WORK/certs/options.test.crt" 2> /dev/null
echo "alice:$(printf 'secret' | openssl passwd -6 -stdin)" > "$WORK/certs/options.test.htpasswd"
cat > "$WORK/conf.d/options.test.conf" <<'CONF'
server {
    listen 80;
    listen 443 ssl;
    ssl_certificate /etc/nginx/certs/options.test.crt;
    ssl_certificate_key /etc/nginx/certs/options.test.key;
    server_name options.test;

    client_max_body_size 1k;

    location ^~ /.well-known/acme-challenge/ {
        root /etc/nginx/certs/acme-challenge;
        default_type text/plain;
    }

    location / {
        allow 127.0.0.1;
        allow 10.0.0.0/8;
        deny all;

        auth_basic "Restricted";
        auth_basic_user_file /etc/nginx/certs/options.test.htpasswd;

        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;

        # proxy_pass like the generated configs: a `return` here would run
        # before the access checks (auth_basic, allow / deny) and skip them.
        proxy_pass http://127.0.0.1:8081;
    }
}
# Stand-in backend for options.test
server {
    listen 127.0.0.1:8081;
    location / { return 200 "backend options.test"; }
}
CONF
chmod -R a+rX "$WORK"

# ── Start nginx ───────────────────────────────────────────────────────
docker run -d --name "$CONTAINER" \
    -v "$WORK/conf.d:/etc/nginx/conf.d" \
    -v "$WORK/certs:/etc/nginx/certs" \
    "$IMAGE" > /dev/null || exit 1

for _ in $(seq 1 20); do
    docker exec "$CONTAINER" curl -s -o /dev/null http://localhost/health.html && break
    sleep 0.5
done

# ── Checks ────────────────────────────────────────────────────────────
pass() { echo "  ok    $1"; }
fail() { echo "  FAIL  $1"; FAILURES=$((FAILURES + 1)); }

# check <description> <expected> <actual>
check() {
    if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected '$2', got '$3')"; fi
}

http_code() {   # http_code <host> <scheme> [path]
    docker exec "$CONTAINER" curl -sk -o /dev/null -w '%{http_code}' \
        --resolve "$1:80:127.0.0.1" --resolve "$1:443:127.0.0.1" "$2://$1${3:-/}"
}

body() {        # body <host> <scheme> [path [curl options...]]
    local host="$1" scheme="$2" path="${3:-/}"
    shift $(( $# < 3 ? $# : 3 ))
    docker exec "$CONTAINER" curl -sk "$@" \
        --resolve "$host:80:127.0.0.1" --resolve "$host:443:127.0.0.1" "$scheme://$host$path"
}

cert_cn() {     # cert_cn <sni>
    docker exec "$CONTAINER" sh -c \
        "echo | openssl s_client -connect 127.0.0.1:443 -servername $1 2>/dev/null \
         | openssl x509 -noout -subject 2>/dev/null" | sed -n 's/.*CN *= *//p'
}

echo "nginx config:"
if docker exec "$CONTAINER" nginx -t > /dev/null 2>&1; then
    pass "nginx -t succeeds"
else
    fail "nginx -t succeeds"
    docker exec "$CONTAINER" nginx -t
fi

echo "Healthcheck:"
check "/health.html returns 200" 200 "$(docker exec "$CONTAINER" curl -s -o /dev/null -w '%{http_code}' http://localhost/health.html)"

echo "Enabled domain (enabled.test):"
check "http redirects to https" 301 "$(http_code enabled.test http)"
check "https reaches the backend" "backend enabled.test" "$(body enabled.test https)"
check "https serves its own certificate" enabled.test "$(cert_cn enabled.test)"

echo "Let's Encrypt challenge (enabled.test):"
check "http serves the challenge file" token-content \
    "$(body enabled.test http /.well-known/acme-challenge/token123)"
check "other http paths still redirect" 301 "$(http_code enabled.test http /some/page)"
for path in /.well-known/acme-challenge/../../enabled.test.key /.well-known/acme-challenge/../../../enabled.test.key \
            /.well-known/acme-challenge/%2e%2e/%2e%2e/enabled.test.key; do
    if body enabled.test http "$path" --path-as-is | grep -q 'PRIVATE KEY'; then
        fail "private key not reachable via $path"
    else
        pass "private key not reachable via $path"
    fi
done

echo "Create-form options (options.test):"
check "basic auth required (http)" 401 "$(http_code options.test http)"
check "basic auth required (https)" 401 "$(http_code options.test https)"
check "http is served without redirect" "backend options.test" "$(body options.test http / -u alice:secret)"
check "https with credentials" "backend options.test" "$(body options.test https / -u alice:secret)"
check "wrong password refused" 401 "$(body options.test https / -u alice:wrong -o /dev/null -w '%{http_code}')"
check "upload limit enforced" 413 \
    "$(body options.test https / -u alice:secret -o /dev/null -w '%{http_code}' --data-binary "$(head -c 4096 /dev/zero | tr '\0' a)")"

echo "Disabled domain (disabled.test):"
check "http returns 503" 503 "$(http_code disabled.test http)"
check "https returns 503" 503 "$(http_code disabled.test https)"
check "https serves its own certificate" disabled.test "$(cert_cn disabled.test)"
if body disabled.test https | grep -q 'Service unavailable'; then
    pass "shows the unavailable page"
else
    fail "shows the unavailable page"
fi

echo "Unknown domain (unknown.test):"
check "http returns 503" 503 "$(http_code unknown.test http)"
check "https returns 503" 503 "$(http_code unknown.test https)"
check "https serves the fallback certificate" unavailable "$(cert_cn unknown.test)"
if body unknown.test http | grep -q 'Service unavailable'; then
    pass "shows the unavailable page"
else
    fail "shows the unavailable page"
fi

echo "Web manager listener (:8443):"
# No web-manager container runs here, so the proxied request must fail with
# 502; what matters is that nginx serves TLS on 8443 and starts without it.
check "https proxies to the manager (502 without it)" 502 \
    "$(docker exec "$CONTAINER" curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:8443/)"
check "plain http on 8443 redirects to https" 301 \
    "$(docker exec "$CONTAINER" curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8443/)"
check "serves the manager certificate" reverse-proxy-manager \
    "$(docker exec "$CONTAINER" sh -c "echo | openssl s_client -connect 127.0.0.1:8443 2>/dev/null \
        | openssl x509 -noout -subject 2>/dev/null" | sed -n 's/.*CN *= *//p')"

echo
if [ "$FAILURES" -eq 0 ]; then
    echo "All routing checks passed."
else
    echo "$FAILURES routing check(s) failed."
    exit 1
fi
