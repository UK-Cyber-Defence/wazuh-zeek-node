#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek sensor: accept a downloaded signing key
# -----------------------------------------------------------------------------
#  Usage : tools/pinned-key.sh FILE FINGERPRINT OUTPUT
#
#  FILE is an OpenPGP public key as downloaded (armoured or binary).
#  FINGERPRINT is the 40 hexadecimal characters this repository pins.
#
#  Succeeds, and writes OUTPUT, only when FILE holds exactly one primary key
#  and that key's fingerprint is FINGERPRINT. OUTPUT is a binary keyring
#  holding that key and nothing else, for apt's "signed-by".
#
#  Comparing the first fingerprint in the file is not enough: a file made of
#  the genuine key followed by another key would pass, and both keys would
#  then be trusted. So a file with more than one key is refused, and OUTPUT
#  is what gpg's own import accepts from FILE, checked once more.
#
#  Exit status: 0 accepted, 1 refused, 2 usage.
# =============================================================================

set -Eeuo pipefail
IFS=$'\n\t'
umask 077
export LC_ALL=C

refuse() { printf 'pinned-key: %s\n' "$*" >&2; exit 1; }

(( $# == 3 )) || { printf 'usage: pinned-key.sh FILE FINGERPRINT OUTPUT\n' >&2; exit 2; }
readonly file=$1 want=${2^^} output=$3
[[ "${want}" =~ ^[0-9A-F]{40}$ ]] || { printf 'pinned-key: the fingerprint must be 40 hexadecimal characters\n' >&2; exit 2; }
[[ -f "${file}" && -s "${file}" ]] || refuse "${file} is missing or empty"

# gpg needs a home directory of its own; it is removed again.
home="$(mktemp -d)"
trap 'rm -rf -- "${home}"' EXIT
gpg_() { gpg --homedir "${home}" --batch --no-options --quiet "$@"; }

listing="$(gpg_ --show-keys --with-colons -- "${file}" 2>/dev/null)" || refuse "${file} is not an OpenPGP key"
keys="$(grep -c -E '^(pub|sec):' <<< "${listing}" || true)"
(( keys == 1 )) || refuse "${file} holds ${keys} keys; exactly one is expected"
fingerprint="$(awk -F: '$1 == "fpr" {print $10; exit}' <<< "${listing}")"
[[ "${fingerprint}" == "${want}" ]] || refuse "fingerprint mismatch: the file's key is ${fingerprint:-unreadable}, and ${want} is pinned"

# The keyring is what gpg's own import accepts from the file, written out
# without being stored (which also needs no gpg-agent), and checked again.
tmp="$(mktemp "${output}.XXXXXX")"
discard() { rm -f -- "${tmp}"; refuse "$@"; }
gpg_ --import-options import-export --import < "${file}" > "${tmp}" 2>/dev/null || discard "gpg could not read the key in ${file}"
[[ -s "${tmp}" ]] || discard "gpg accepted no key from ${file}"
written="$(gpg_ --show-keys --with-colons -- "${tmp}" 2>/dev/null |
    awk -F: '$1 == "pub" || $1 == "sec" {n++} $1 == "fpr" && !seen {seen = 1; f = $10} END {print n + 0, f}')"
[[ "${written}" == "1 ${want}" ]] || discard "the keyring to be written does not hold the pinned key alone"
chmod 0644 -- "${tmp}"
mv -f -- "${tmp}" "${output}"
