#!/usr/bin/env bash
# Only the disposable fixture is modified; the audited system is never changed.
repo="$1"
scenario="$2"
fixed_time="${3:-2026-12-12T00:00:00Z}"
temporary=$(mktemp -d) || exit 1
trap 'rm -rf -- "$temporary"' EXIT
cp -R "$repo/samples/linux/$scenario/." "$temporary/" || exit 1
while read -r mode path; do
    [ -n "$mode" ] || continue
    case "$path" in /*|*..*) printf '잘못된 fixture 경로\n' >&2; exit 1;; esac
    chmod "$mode" "$temporary/$path" || exit 1
done < "$temporary/permissions.txt"
bash "$repo/scripts/linux/linux_audit.sh" --root "$temporary" --scenario "$scenario" --fixed-time "$fixed_time"
