# Shared curl helper for Behemoth scripts.
# Source from other scripts: source "$(dirname "$0")/lib/behemoth_curl.sh"
#
# Uses BEHEMOTH_BASE and optional BEHEMOTH_API_KEY (Bearer).

behemoth_curl() {
  local args=(-sS)
  if [[ -n "${BEHEMOTH_API_KEY:-}" ]]; then
    args+=(-H "Authorization: Bearer ${BEHEMOTH_API_KEY}")
  fi
  curl "${args[@]}" "$@"
}

behemoth_curl_json() {
  local method="$1"
  local path="$2"
  shift 2
  local url="${BEHEMOTH_BASE:-http://127.0.0.1:3000}${path}"
  if [[ $# -gt 0 ]]; then
    behemoth_curl -X "$method" "$url" -H 'content-type: application/json' "$@"
  else
    behemoth_curl -X "$method" "$url"
  fi
}
