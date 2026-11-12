#!/usr/bin/env bash
# Rebase the AdmrlOS patch stack onto a new upstream quic-go release tag.
#
# The source branch (default: HEAD) must look like this:
#
#   <upstream tag recorded in tools/admrl/BASE>
#     <patch 1> ... <patch N>     functional patches and the fork metadata
#                                 commit, all in upstream's import path
#     <rename>                    output of tools/admrl/rename-module.sh
#
# The script replays patches 1..N onto the new tag in a temporary worktree
# (your checkout is not touched), records the new base in tools/admrl/BASE and
# README.md, regenerates the rename commit, runs go build/vet/test -short, and
# creates the branch admrl/vX.Y for the new tag. With --push it pushes that
# branch. It never creates or pushes tags and never force-pushes.
#
# If admrl/vX.Y already exists with different content (e.g. a patch release
# v0.65.1 for an existing admrl/v0.65), the result goes to admrl/vX.Y.Z
# instead. Running it again with the same inputs is a no-op.
#
# Usage:
#   tools/admrl/rebase-upstream.sh <upstream-tag> [options]
#
# Options:
#   --push            push the resulting branch to the remote (no force)
#   --from REF        source branch to rebase (default: HEAD)
#   --branch NAME     name of the branch to create (default: see above)
#   --remote NAME     remote to push to (default: origin)
#   --upstream URL    upstream repository (default: the "upstream" remote,
#                     else https://github.com/quic-go/quic-go)
#   --report FILE     also write a Markdown report to FILE
#   --skip-tests      skip go test -short (build and vet still run)
#   --keep-worktree   keep the temporary worktree after a failure
#
# Exit codes: 0 success or nothing to do, 1 usage/environment error,
#             2 conflict while replaying a patch, 3 build/vet/test failure.
set -euo pipefail

die() {
	echo "rebase-upstream: $*" >&2
	exit 1
}

TAG=""
PUSH=0
FROM="HEAD"
BRANCH=""
REMOTE="origin"
UPSTREAM=""
REPORT=""
SKIP_TESTS=0
KEEP=0
while [[ $# -gt 0 ]]; do
	case "$1" in
	--push) PUSH=1 ;;
	--from) FROM="$2"; shift ;;
	--branch) BRANCH="$2"; shift ;;
	--remote) REMOTE="$2"; shift ;;
	--upstream) UPSTREAM="$2"; shift ;;
	--report) REPORT="$2"; shift ;;
	--skip-tests) SKIP_TESTS=1 ;;
	--keep-worktree) KEEP=1 ;;
	-h | --help) sed -n '2,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
	-*) die "unknown option $1" ;;
	*) [[ -z "$TAG" ]] || die "unexpected argument $1"; TAG="$1" ;;
	esac
	shift
done
[[ -n "$TAG" ]] || die "usage: $0 <upstream-tag> [--push] [--from REF] [--branch NAME] (see --help)"
[[ "$TAG" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || die "$TAG is not a release tag of the form vX.Y.Z"
MINOR="v${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"

REPO=$(git rev-parse --show-toplevel)
cd "$REPO"
[[ -n "$REPORT" && "$REPORT" != /* ]] && REPORT="$PWD/$REPORT"

if [[ -z "$UPSTREAM" ]]; then
	UPSTREAM=$(git remote get-url upstream 2>/dev/null || echo https://github.com/quic-go/quic-go)
fi

# Go environment: this repository has no vendor directory and must not use a workspace.
export GOFLAGS="" GOWORK=off
if [[ "$(go env GOPROXY)" == "off" ]]; then export GOPROXY=https://proxy.golang.org,direct; fi

report() { # report <markdown...>: print and append to the report file
	printf '%s\n' "$@"
	if [[ -n "$REPORT" ]]; then printf '%s\n' "$@" >>"$REPORT"; fi
}
[[ -n "$REPORT" ]] && : >"$REPORT"

# --- source stack ------------------------------------------------------------
SRC=$(git rev-parse --verify "$FROM^{commit}") || die "cannot resolve $FROM"
RENAME_SUBJECT=$(tools/admrl/rename-module.sh --message | head -1)
[[ "$(git log -1 --format=%s "$SRC")" == "$RENAME_SUBJECT" ]] ||
	die "$FROM is not a rename commit (expected subject: $RENAME_SUBJECT)"

if base_line=$(git show "$SRC:tools/admrl/BASE" 2>/dev/null); then
	read -r OLD_TAG OLD_SHA <<<"$base_line"
else
	OLD_TAG=$(git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' --exclude '*-*' "$SRC") ||
		die "no tools/admrl/BASE and no upstream release tag in the history of $FROM"
	OLD_SHA=$(git rev-parse "$OLD_TAG^{commit}")
fi
git merge-base --is-ancestor "$OLD_SHA" "$SRC" || die "recorded base $OLD_TAG ($OLD_SHA) is not an ancestor of $FROM"
[[ -z "$(git rev-list --merges "$OLD_SHA..$SRC")" ]] || die "the patch stack $OLD_TAG..$FROM contains merge commits"
PATCHES=()
while IFS= read -r c; do PATCHES+=("$c"); done < <(git rev-list --reverse "$OLD_SHA..$SRC^")
[[ ${#PATCHES[@]} -gt 0 ]] || die "no patches between $OLD_TAG and the rename commit"

# --- new base ----------------------------------------------------------------
git fetch -q --no-tags "$UPSTREAM" "refs/tags/$TAG" || die "cannot fetch tag $TAG from $UPSTREAM"
NEW_SHA=$(git rev-parse "FETCH_HEAD^{commit}")
if local_tag=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}"); then
	[[ "$local_tag" == "$NEW_SHA" ]] || die "local tag $TAG ($local_tag) differs from upstream ($NEW_SHA)"
fi

echo "source:   $FROM ($(git rev-parse --short "$SRC")), base $OLD_TAG ($OLD_SHA)"
echo "new base: $TAG ($NEW_SHA) from $UPSTREAM"
echo "patches:  ${#PATCHES[@]}"

# --- replay in a temporary worktree -----------------------------------------
WORK=$(mktemp -d "${TMPDIR:-/tmp}/admrl-rebase.XXXXXX")
WT="$WORK/tree"
LOG="$WORK/log"
cleanup() {
	local rc=$?
	if [[ $rc -ne 0 && $KEEP -eq 1 ]]; then
		echo "worktree kept at $WT (remove with: git worktree remove --force $WT)" >&2
	else
		git -C "$REPO" worktree remove --force "$WT" >/dev/null 2>&1 || true
		rm -rf "$WORK"
	fi
	exit $rc
}
trap cleanup EXIT
git worktree add -q --detach "$WT" "$NEW_SHA"
cd "$WT"

DROPPED=()
for p in "${PATCHES[@]}"; do
	subject=$(git log -1 --format=%s "$p")
	if git cherry-pick --allow-empty-message "$p" >/dev/null 2>"$LOG"; then
		echo "  applied  $(git rev-parse --short HEAD) $subject"
		continue
	fi
	if [[ -z "$(git diff --name-only --diff-filter=U)" ]] && git diff --cached --quiet; then
		git cherry-pick --skip
		DROPPED+=("$(git rev-parse --short "$p") $subject")
		echo "  dropped  (already in $TAG) $subject"
		continue
	fi
	files=()
	while IFS= read -r f; do files+=("$f"); done < <(git diff --name-only --diff-filter=U)
	report "## Upstream rebase onto $TAG stopped on a conflict" "" \
		"- Source: \`$FROM\` at \`$(git -C "$REPO" rev-parse --short "$SRC")\`, base $OLD_TAG" \
		"- New base: $TAG \`$NEW_SHA\`" \
		"- Conflicting patch: \`$(git rev-parse --short "$p")\` $subject" "" \
		"Conflicting files and the upstream commits that changed them ($OLD_TAG..$TAG):" ""
	for f in ${files[@]+"${files[@]}"}; do
		report "- \`$f\`"
		# shellcheck disable=SC2016 # backquotes are Markdown
		while IFS= read -r line; do report "  - $line"; done < <(git log --format='`%h` %s' "$OLD_SHA..$NEW_SHA" -- "$f" | head -20)
	done
	report "" "Resolve by hand:" "" '```' \
		"git checkout -b admrl/$MINOR $TAG" \
		"git cherry-pick $(git -C "$REPO" rev-parse --short "${PATCHES[0]}")^..$(git -C "$REPO" rev-parse --short "${PATCHES[${#PATCHES[@]}-1]}")   # resolve, port to the new APIs, git cherry-pick --continue" \
		"printf '%s %s\\n' $TAG $NEW_SHA > tools/admrl/BASE   # and update the Base line in README.md; amend the metadata commit" \
		"tools/admrl/rename-module.sh && git commit -a -F <(tools/admrl/rename-module.sh --message)" \
		'```'
	git cherry-pick --abort || true
	exit 2
done

# --- record the new base in the metadata commit ------------------------------
if [[ "$OLD_TAG $OLD_SHA" != "$TAG $NEW_SHA" ]]; then
	meta=$(git log -1 --format=%H "$NEW_SHA..HEAD" -- tools/admrl/BASE)
	[[ -n "$meta" ]] || die "no patch in the stack contains tools/admrl/BASE"
	printf '%s %s\n' "$TAG" "$NEW_SHA" >tools/admrl/BASE
	sed -E -i.bak \
		-e "s/^(- Base: upstream \*\*)v[0-9]+\.[0-9]+\.[0-9]+(\*\*, \`)[0-9a-f]{40}(\`)/\1$TAG\2$NEW_SHA\3/" \
		-e "/^- Branch: /s#admrl/v[0-9]+\.[0-9]+#admrl/$MINOR#" \
		-e "/^- Branch: /s#\`v[0-9]+\.[0-9]+\.Z-admrl\.N\`#\`$MINOR.Z-admrl.N\`#" \
		-e "s#(go get github\.com/AdmrlOS/quic-go@)v[0-9]+\.[0-9]+\.[0-9]+(-admrl\.1)#\1$TAG\2#" \
		README.md
	rm -f README.md.bak
	git add tools/admrl/BASE README.md
	git commit -q --fixup="$meta"
	GIT_SEQUENCE_EDITOR=true git rebase -q -i --autosquash "$NEW_SHA" >/dev/null
fi

# --- regenerate the rename commit --------------------------------------------
tools/admrl/rename-module.sh
git add -A
git commit -q -F <(tools/admrl/rename-module.sh --message)
RESULT=$(git rev-parse HEAD)

# --- verify ------------------------------------------------------------------
verify() {
	echo "verify: $*"
	if ! "$@" >"$LOG" 2>&1; then
		tail -n 60 "$LOG" >&2
		report "## Upstream rebase onto $TAG failed verification" "" \
			"\`$*\` failed on \`$(git rev-parse --short HEAD)\` (all patches applied cleanly)." "" \
			'```' "$(grep -E -- '^(--- FAIL|FAIL|panic:|.*\.go:[0-9]+:[0-9]+:)' "$LOG" | head -40)" '```'
		exit 3
	fi
}
verify tools/admrl/rename-module.sh --check
gofmt_clean() { [[ -z "$(gofmt -l . 2>&1)" ]]; }
verify gofmt_clean
verify go build ./...
verify go vet ./...
if [[ $SKIP_TESTS -eq 0 ]]; then verify go test -short ./...; fi

# --- branch ------------------------------------------------------------------
cd "$REPO"
same_tree() { [[ "$(git rev-parse "$1^{tree}")" == "$(git rev-parse "$RESULT^{tree}")" ]]; }
existing() { # existing <branch>: print the local or remote commit of a branch, if any
	git rev-parse -q --verify "refs/heads/$1^{commit}" ||
		git ls-remote --heads "$REMOTE" "refs/heads/$1" 2>/dev/null | awk '{print $1}' | grep . ||
		true
}
if [[ -z "$BRANCH" ]]; then
	BRANCH="admrl/$MINOR"
	cur=$(existing "$BRANCH")
	if [[ -n "$cur" ]] && ! { git cat-file -e "$cur" 2>/dev/null && same_tree "$cur"; }; then
		BRANCH="admrl/$TAG"
	fi
fi
cur=$(existing "$BRANCH")
if [[ -n "$cur" ]]; then
	git cat-file -e "$cur" 2>/dev/null || git fetch -q "$REMOTE" "refs/heads/$BRANCH"
	if same_tree "$cur"; then
		echo "branch $BRANCH already has this result ($(git rev-parse --short "$cur")); nothing to do"
		RESULT="$cur"
	else
		die "branch $BRANCH already exists with different content; delete it or pass --branch"
	fi
fi
if ! git rev-parse -q --verify "refs/heads/$BRANCH" >/dev/null; then
	git branch "$BRANCH" "$RESULT"
	echo "created  $BRANCH at $(git rev-parse --short "$RESULT")"
fi
echo "result   $BRANCH $(git rev-parse "refs/heads/$BRANCH")"
if [[ $PUSH -eq 1 ]]; then
	remote_sha=$(git ls-remote --heads "$REMOTE" "refs/heads/$BRANCH" | awk '{print $1}')
	if [[ -z "$remote_sha" ]]; then
		git push "$REMOTE" "refs/heads/$BRANCH:refs/heads/$BRANCH"
	elif [[ "$remote_sha" == "$(git rev-parse "refs/heads/$BRANCH")" ]]; then
		echo "$REMOTE/$BRANCH is already up to date"
	else
		die "$REMOTE/$BRANCH exists at $remote_sha; refusing to force-push"
	fi
fi

report "## Upstream rebase onto $TAG" "" \
	"- Branch: \`$BRANCH\` at \`$(git rev-parse "$BRANCH")\`" \
	"- Previous base: $OLD_TAG \`$OLD_SHA\`; new base: $TAG \`$NEW_SHA\`" \
	"- Upstream commits: $(git rev-list --count "$OLD_SHA..$NEW_SHA") ($OLD_TAG..$TAG)" \
	"- Patches replayed: $(( ${#PATCHES[@]} - ${#DROPPED[@]} )) of ${#PATCHES[@]}; verified with go build, go vet$([[ $SKIP_TESTS -eq 0 ]] && echo ', go test -short')"
for d in ${DROPPED[@]+"${DROPPED[@]}"}; do report "- Dropped (now empty): $d"; done
report "" "Next steps:" "" \
	"1. Review each patch against the upstream changes in the files it touches: \`git range-diff $OLD_SHA..$SRC $NEW_SHA..$BRANCH\`." \
	"2. Push the branch$([[ $PUSH -eq 1 ]] && echo ' (done)') and wait for CI on its exact head." \
	"3. Tag the rename commit: \`git tag -a $TAG-admrl.1 $BRANCH\` and push the tag."
