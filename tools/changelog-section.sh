#!/usr/bin/env bash
# =============================================================================
#  UK Cyber Defence - Zeek node: print one version's section of CHANGELOG.md
# -----------------------------------------------------------------------------
#  Usage : tools/changelog-section.sh VERSION
#
#  Prints the text under "## [VERSION]" up to the next "## [" heading, without
#  the heading itself. Prints nothing and exits 1 if there is no such section.
#  Used by the release workflow for the release notes and by CI to check that
#  the version in the VERSION file has been written up.
# =============================================================================
set -Eeuo pipefail
export LC_ALL=C
version="${1:?usage: $0 VERSION}"
[[ "${version}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]{1,24})?$ ]] || { echo "not a version: ${version}" >&2; exit 2; }
cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/.."
awk -v want="## [${version}]" '
    index($0, "## [") == 1 { on = (index($0, want) == 1 && (length($0) == length(want) || substr($0, length(want) + 1, 1) == " ")); next }
    on { print; found = 1 }
    END { exit found ? 0 : 1 }
' CHANGELOG.md | sed -e '/./,$!d'
