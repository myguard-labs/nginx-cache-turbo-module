#!/usr/bin/env bash
# Each Semgrep consumer, engine pin, commit and individual rule URL must turn
# lint-semgrep-pin red when independently mutated.
set -euo pipefail

REPO="$(git rev-parse --show-toplevel)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
files=(ci/linter/run-semgrep.sh ci/linter/lint-semgrep-pin.sh ci/linter/lint-c.sh
       ci/linter/install-linters.sh
       .github/workflows/security-scanners.yml)
for file in "${files[@]}"; do
    mkdir -p "$TMP/$(dirname "$file")"
    cp "$REPO/$file" "$TMP/$file"
done

# A version probe must reach the scanner without the online update check.
mkdir "$TMP/bin"
cat > "$TMP/bin/semgrep" <<'EOF'
#!/usr/bin/env bash
case "$*" in
    '--version --disable-version-check'|'--disable-version-check --version')
        echo '1.169.0' ;;
    scan\ *) echo 'scan reached' ;;
    *) echo 'Semgrep version probe did not disable update checks' >&2; exit 1 ;;
esac
EOF
chmod +x "$TMP/bin/semgrep"
if ! output=$(PATH="$TMP/bin:$PATH" "$TMP/ci/linter/run-semgrep.sh") ||
    [ "$output" != 'scan reached' ]; then
    echo 'Semgrep offline version probe did not reach the scanner' >&2
    exit 1
fi
echo 'Semgrep offline version probe reaches the scanner'

expect_red() {
    local label="$1"
    if SEMGREP_PIN_ROOT="$TMP" bash "$TMP/ci/linter/lint-semgrep-pin.sh" >/dev/null 2>&1; then
        echo "✗ $label mutation stayed green" >&2
        exit 1
    fi
    echo "✓ $label mutation turns the Semgrep contract red"
}

# Without a mutation it must be green, or every control below proves nothing.
SEMGREP_PIN_ROOT="$TMP" bash "$TMP/ci/linter/lint-semgrep-pin.sh" || {
    echo '✗ the copy without a mutation is red' >&2
    exit 1
}

for file in ci/linter/lint-c.sh \
            .github/workflows/security-scanners.yml; do
    sed -i 's;ci/linter/run-semgrep\.sh;ci/linter/run-semgrep-disabled.sh;' "$TMP/$file"
    expect_red "$file consumer"
    cp "$REPO/$file" "$TMP/$file"
done
for file in ci/linter/install-linters.sh .github/workflows/security-scanners.yml; do
    sed -i 's/semgrep==1\.169\.0/semgrep==1.169.1/' "$TMP/$file"
    expect_red "$file engine"
    cp "$REPO/$file" "$TMP/$file"
done
sed -i "s/expected='1\.169\.0'/expected='1.169.1'/" "$TMP/ci/linter/run-semgrep.sh"
expect_red 'runner engine'
cp "$REPO/ci/linter/run-semgrep.sh" "$TMP/ci/linter/run-semgrep.sh"
sed -i "s/40b8c63f75dc7c22c8a77482d73bfb864b146f7e/0000000000000000000000000000000000000000/" \
    "$TMP/ci/linter/run-semgrep.sh"
expect_red 'rule revision'
cp "$REPO/ci/linter/run-semgrep.sh" "$TMP/ci/linter/run-semgrep.sh"
for rule in double-free insecure-use-gets-fn insecure-use-printf-fn \
            insecure-use-scanf-fn insecure-use-strcat-fn insecure-use-string-copy-fn \
            insecure-use-strtok-fn random-fd-exhaustion use-after-free; do
    sed -i "s;/$rule\.yaml;/$rule.disabled;" "$TMP/ci/linter/run-semgrep.sh"
    expect_red "$rule URL"
    cp "$REPO/ci/linter/run-semgrep.sh" "$TMP/ci/linter/run-semgrep.sh"
done
