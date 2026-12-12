#!/usr/bin/env bash
# shellcheck disable=SC2016,SC2034,SC2317,SC2329  # the tests are strings that check() evaluates
# =============================================================================
#  UK Cyber Defence - Zeek sensor: tests of the signing-key check
# -----------------------------------------------------------------------------
#  Usage : tests/key-tests.sh
#
#  Runs tools/pinned-key.sh against key files made here with gpg. It checks
#  that the pinned key alone is accepted, armoured or binary and with a
#  subkey, and that the keyring written holds that key and nothing else; and
#  that every other file is refused and writes nothing: another key, the
#  pinned key followed by another key, another key followed by the pinned
#  key, an empty file and a file that is not a key.
#
#  Needs gpg. Nothing is downloaded and nothing outside a temporary
#  directory is written.
# =============================================================================

set -uo pipefail
export LC_ALL=C

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
readonly ROOT TOOL="${ROOT}/tools/pinned-key.sh"
command -v gpg >/dev/null || { echo "gpg is needed for this test" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf -- "${work}"' EXIT
export GNUPGHOME="${work}/home"
mkdir -m 0700 "${GNUPGHOME}"

new_key() { gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-generate-key "$1 <$1@example.invalid>" ed25519 sign 1d 2>/dev/null; }
fpr_of()  { gpg --batch --with-colons --list-keys "$1" 2>/dev/null | awk -F: '$1 == "fpr" {print $10; exit}'; }
new_key pinned; new_key other
pinned="$(fpr_of pinned)"; other="$(fpr_of other)"
gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-add-key "${pinned}" cv25519 encr 1d 2>/dev/null
gpg --batch --armor --export "${pinned}" > "${work}/pinned.asc"
gpg --batch --export "${pinned}" > "${work}/pinned.bin"
gpg --batch --armor --export "${other}" > "${work}/other.asc"
cat "${work}/pinned.asc" "${work}/other.asc" > "${work}/pinned-then-other.asc"
cat "${work}/other.asc" "${work}/pinned.asc" > "${work}/other-then-pinned.asc"
gpg --batch --export "${pinned}" "${other}" > "${work}/both.bin"
: > "${work}/empty"
printf 'not a key\n' > "${work}/text"
unset GNUPGHOME

fail=0; n=0
check() {   # $1 = description, $2 = a test that must succeed
    n=$((n + 1))
    if eval "$2" >/dev/null 2>&1; then printf '  PASS %s\n' "$1"; else printf '  FAIL %s\n' "$1"; fail=1; fi
}
keys_in() { gpg --homedir "${work}/view" --batch --no-options --show-keys --with-colons -- "$1" 2>/dev/null | awk -F: '$1 == "pub" {n++} $1 == "fpr" && !seen {seen = 1; f = $10} END {print n + 0, f}'; }
mkdir -m 0700 "${work}/view"
out="${work}/out.gpg"

check "the pinned key alone is accepted (armoured)" '"${TOOL}" "${work}/pinned.asc" "${pinned}" "${out}" && [[ "$(keys_in "${out}")" == "1 ${pinned}" ]]'
rm -f "${out}"
check "the pinned key alone is accepted (binary), with its subkey kept" '"${TOOL}" "${work}/pinned.bin" "${pinned}" "${out}" && [[ "$(keys_in "${out}")" == "1 ${pinned}" ]] && gpg --homedir "${work}/view" --batch --no-options --show-keys --with-colons -- "${out}" | grep -q "^sub:"'
check "the keyring is readable by apt (mode 0644)" '[[ "$(stat -c %a "${out}")" == 644 ]]'
check "a lower-case fingerprint is accepted" 'rm -f "${out}"; "${TOOL}" "${work}/pinned.asc" "${pinned,,}" "${out}" && [[ -s "${out}" ]]'
for bad in other.asc pinned-then-other.asc other-then-pinned.asc both.bin empty text; do
    rm -f "${out}"
    check "refused, and nothing written: ${bad}" '! "${TOOL}" "${work}/${bad}" "${pinned}" "${out}" && [[ ! -e "${out}" ]]'
done
check "the refusal of two keys says so" 'm="$("${TOOL}" "${work}/pinned-then-other.asc" "${pinned}" "${out}" 2>&1)"; grep -q "holds 2 keys" <<< "$m"'
check "a wrong pin is refused" '! "${TOOL}" "${work}/pinned.asc" "${other}" "${out}" && [[ ! -e "${out}" ]]'
check "a fingerprint that is not one is a usage error" '"${TOOL}" "${work}/pinned.asc" "ABCD" "${out}"; [[ $? == 2 ]]'
check "a refusal leaves an existing keyring alone" 'printf old > "${out}"; ! "${TOOL}" "${work}/both.bin" "${pinned}" "${out}" && [[ "$(cat "${out}")" == old ]]'
check "no temporary file is left beside the keyring" '[[ -z "$(find "${work}" -maxdepth 1 -name "out.gpg.*")" ]]'

if (( fail == 0 )); then echo "all ${n} checks passed"; else echo "some checks FAILED"; fi
exit "${fail}"
