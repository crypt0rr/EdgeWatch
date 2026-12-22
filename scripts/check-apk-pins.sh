#!/usr/bin/env bash

# Compare every `apk add` pin in the Dockerfile with the current package index
# of the Alpine branch that the pin's stage builds on. A stable Alpine branch
# keeps only the newest build of each package and removes the pinned build
# when it publishes an update. Image builds that reuse a cached layer keep
# passing, but the next build without a cache, such as the release build,
# fails. The build stages run on the build platform and the runtime stage on
# each target platform, so every pin must be in the x86_64 and the aarch64
# index, from the main or the community repository.
#
# Alpine can publish an update for one architecture days before the other.
# While the indexes list different builds of a package, no single version is in
# both. The check calls that a split, because an update to either version
# breaks the other platform. For that time, the runtime stage may pin the
# package per target architecture, only in the form that architecture_pins
# reads below. The check compares such a pin only with the index of its own
# architecture. The maintainer guide has the procedure, in "Alpine version
# splits" in docs/src/content/docs/maintainers/contributing.md.
#
# Exit status:
# 0  Every pin is current. During a split, that takes a pin per architecture.
#    Once both indexes list the same version again, a note says that one pin
#    is enough, but the pins per architecture still pass while they are
#    current.
# 1  A pin needs attention: it is stale, because its index no longer has the
#    pinned version, or it is one pin for both architectures during a split.
#    Such a pin fails even when one index still has it, because the other
#    index does not. A build stage cannot pin per architecture, so the split
#    of its package keeps this status until it is over.
# 2  The Dockerfile or an index cannot be read, or the Dockerfile has an
#    `apk add` that this check does not support.
#
# Set ALPINE_MIRROR to read the indexes from another HTTPS mirror.
set -euo pipefail

if [[ $# -gt 1 ]]; then
  echo "usage: $0 [DOCKERFILE]" >&2
  exit 2
fi
dockerfile="${1:-Dockerfile}"
mirror="${ALPINE_MIRROR:-https://dl-cdn.alpinelinux.org/alpine}"
mirror="${mirror%/}"
architectures=(x86_64 aarch64)
repositories=(main community)
if [[ ! -f "$dockerfile" ]]; then
  echo "Dockerfile not found: $dockerfile" >&2
  exit 2
fi

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

# Print "BRANCH ARCHITECTURE PACKAGE=VERSION LINE" for each package of each
# `apk add`, after joining continuation lines and dropping comment and blank
# lines as Docker does. ARCHITECTURE is "all" unless the pin is for one target
# architecture, and LINE is where its RUN starts. A stage takes its branch from
# an alpine:3.N base or an image tag ending in -alpine3.N, or from the earlier
# stage it builds on. An unpinned package, a package that one RUN pins twice,
# an apk option that can change the repository or the installed set, a stage
# whose branch is unknown, and any other way to select packages by TARGETARCH
# fail closed.
awk '
function fail(message) {
  print FILENAME ":" start ": " message > "/dev/stderr"
  failed = 1
  exit 2
}
function alpine_branch(image,    reference, tag, name, slash, colon, i) {
  reference = image
  sub(/@.*/, "", reference)
  if (tolower(reference) in stage_branch) return stage_branch[tolower(reference)]
  slash = 0
  for (i = length(reference); i > 0; i--) {
    if (substr(reference, i, 1) == "/") { slash = i; break }
  }
  colon = 0
  for (i = length(reference); i > slash; i--) {
    if (substr(reference, i, 1) == ":") { colon = i; break }
  }
  if (colon == 0) return ""
  tag = substr(reference, colon + 1)
  name = substr(reference, slash + 1, colon - slash - 1)
  if (match(tag, /(^|-)alpine3\.[0-9]+(\.[0-9]+)?$/)) {
    tag = substr(tag, RSTART, RLENGTH)
    sub(/^-?alpine/, "", tag)
  } else if (name != "alpine" || tag !~ /^3\.[0-9]+(\.[0-9]+)?$/) {
    return ""
  }
  if (tag ~ /^3\.[0-9]+\.[0-9]+$/) sub(/\.[0-9]+$/, "", tag)
  return tag
}
# The name of a pinned package.
function package_name(word) {
  if (word !~ /^[a-z0-9][a-z0-9._+-]*=[0-9][0-9A-Za-z.+~_-]*$/) {
    fail("apk package " word " must be pinned to a version")
  }
  sub(/=.*/, "", word)
  return word
}
function claim(name) {
  if (name in claimed) fail("apk package " name " is pinned more than once")
  claimed[name] = 1
}
# Require the words of form from position on, and return the position after it.
function expect(words, position, form,    expected, total, i) {
  total = split(form, expected, " ")
  for (i = 1; i <= total; i++) {
    if (words[position + i - 1] != expected[i]) {
      fail("apk add in a RUN that uses TARGETARCH must have the documented form: expected " expected[i] " but found " words[position + i - 1])
    }
  }
  return position + total
}
# Read the one form that pins packages per target architecture:
#   ARG TARGETARCH
#   RUN case "${TARGETARCH}" in
#         amd64) set -- PACKAGE=VERSION... ;;
#         arm64) set -- PACKAGE=VERSION... ;;
#         *) echo "no apk pins for ${TARGETARCH}" >&2; exit 1 ;;
#       esac
#       && apk add --no-cache "$@" PACKAGE=VERSION...
# Both architectures name the same packages in the same order. Print their
# pins and return the position of "$@". The packages after it have one pin.
function architecture_pins(words,    position, names, total, i) {
  if (!on_target) fail("only a stage without --platform may pin apk packages per TARGETARCH")
  if (!target_argument) fail("a stage that pins apk packages per TARGETARCH must declare ARG TARGETARCH first, without a default")
  position = expect(words, 2, "case \"${TARGETARCH}\" in amd64) set --")
  for (total = 0; words[position] != ";;"; position++) {
    names[++total] = package_name(words[position])
    claim(names[total])
    print branch " x86_64 " words[position] " " start
  }
  position = expect(words, position, ";; arm64) set --")
  for (i = 0; words[position] != ";;"; position++) {
    if (package_name(words[position]) != names[++i]) break
    print branch " aarch64 " words[position] " " start
  }
  if (total == 0 || i != total || words[position] != ";;") {
    fail("amd64 and arm64 must pin the same apk packages in the same order")
  }
  position = expect(words, position, ";; *) echo \"no apk pins for ${TARGETARCH}\" >&2; exit 1 ;; esac && apk add --no-cache \"$@\"")
  return position - 1
}
function instruction(text,    words, count, image, index_, word, selected) {
  count = split(text, words, /[ \t]+/)
  if (count == 0) return
  word = toupper(words[1])
  if (word == "FROM") {
    index_ = 2
    on_target = 1
    while (index_ <= count && words[index_] ~ /^--/) {
      if (words[index_] ~ /^--platform/) on_target = 0
      index_++
    }
    image = words[index_]
    branch = alpine_branch(image)
    if (tolower(image) in stage_on_target) on_target = on_target && stage_on_target[tolower(image)]
    if (index_ + 2 <= count && toupper(words[index_ + 1]) == "AS") {
      stage_branch[tolower(words[index_ + 2])] = branch
      stage_on_target[tolower(words[index_ + 2])] = on_target
    }
    in_stage = 1
    target_argument = 0
    return
  }
  if (word == "ARG") {
    for (index_ = 2; index_ <= count; index_++) {
      if (words[index_] ~ /^TARGETARCH(=|$)/) target_argument = (words[index_] == "TARGETARCH")
    }
    return
  }
  if (word != "RUN") return
  split("", claimed)
  selected = 0
  if (text ~ /TARGETARCH/ && text ~ /[ \t]apk[ \t]+add([ \t]|$)/) selected = architecture_pins(words)
  for (index_ = 2; index_ < count; index_++) {
    if (words[index_] != "apk" || words[index_ + 1] != "add") continue
    if (!in_stage) fail("apk add before the first FROM")
    if (branch == "") fail("cannot tell the Alpine branch of the stage that runs apk add")
    packages = 0
    for (index_ += 2; index_ <= count; index_++) {
      word = words[index_]
      if (word ~ /^(&&|\|\||;|\|)/ || word ~ /^[0-9]*[<>]/) break
      if (word == "--no-cache") continue
      if (word ~ /^-/) fail("apk add option " word " is not supported by this check")
      packages++
      if (index_ == selected) continue
      claim(package_name(word))
      print branch " all " word " " start
    }
    if (packages == 0) fail("apk add installs no package")
  }
}
{
  sub(/\r$/, "")
  if (logical == "") start = FNR
  if ($0 ~ /^[ \t]*(#|$)/) next
  # Docker continues a line whose backslash only blanks follow.
  if ($0 ~ /\\[ \t]*$/) {
    sub(/\\[ \t]*$/, "")
    logical = logical $0 " "
    next
  }
  logical = logical $0
  sub(/^[ \t]+/, "", logical)
  sub(/[ \t]+$/, "", logical)
  instruction(logical)
  logical = ""
}
END {
  if (failed) exit 2
  if (logical != "") { sub(/^[ \t]+/, "", logical); sub(/[ \t]+$/, "", logical); instruction(logical) }
}
' "$dockerfile" | LC_ALL=C sort -u > "$workdir/pin-lines" || exit 2
# Stages can share a pin. It counts once.
cut -d' ' -f1-3 "$workdir/pin-lines" | LC_ALL=C uniq > "$workdir/pins"
if [[ ! -s "$workdir/pins" ]]; then
  echo "$dockerfile has no apk add package" >&2
  exit 2
fi

stale=0
split=0
total=0
while read -r branch; do
  for architecture in "${architectures[@]}"; do
    index="$workdir/v$branch-$architecture"
    : > "$index"
    for repository in "${repositories[@]}"; do
      url="$mirror/v$branch/$repository/$architecture/APKINDEX.tar.gz"
      archive="$workdir/APKINDEX.tar.gz"
      if ! curl --fail --silent --show-error --location --proto '=https,file' --proto-redir '=https' \
          --retry 3 --max-time 120 --output "$archive" "$url"; then
        echo "could not download $url" >&2
        exit 2
      fi
      # Each record names its package on a P: line and its version on a V:
      # line, and a blank line ends it.
      if ! tar -xzOf "$archive" APKINDEX > "$workdir/APKINDEX" ||
          ! awk '/^P:/ { name = substr($0, 3) } /^V:/ { version = substr($0, 3) }
              /^$/ { if (name != "") print name "=" version; name = version = "" }
              END { if (name != "") print name "=" version }' "$workdir/APKINDEX" >> "$index"; then
        echo "could not read the package index at $url" >&2
        exit 2
      fi
    done
    if [[ ! -s "$index" ]]; then
      echo "the Alpine v$branch $architecture index lists no package" >&2
      exit 2
    fi
  done
  while read -r pin_branch scope pin; do
    [[ "$pin_branch" == "$branch" ]] || continue
    total=$((total + 1))
    package="${pin%%=*}"
    label="$pin"
    compared=("${architectures[@]}")
    if [[ "$scope" != all ]]; then
      label="$pin for $scope"
      compared=("$scope")
    fi
    # The builds of the package that each index lists, and those in both.
    for architecture in "${architectures[@]}"; do
      awk -F= -v name="$package" '$1 == name' "$workdir/v$branch-$architecture" |
        LC_ALL=C sort -u > "$workdir/listed-$architecture"
    done
    common="$(LC_ALL=C comm -12 "$workdir/listed-x86_64" "$workdir/listed-aarch64" | paste -sd, -)"
    missing=""
    for architecture in "${compared[@]}"; do
      listed="$workdir/listed-$architecture"
      if grep -Fxq -- "$pin" "$listed"; then
        continue
      fi
      current="$(paste -sd, "$listed")"
      missing+="  $architecture: ${current:-no $package package}"$'\n'
    done
    if [[ -z "$missing" ]]; then
      echo "current: $label (Alpine v$branch)"
    elif [[ "$scope" == all && -z "$common" && -s "$workdir/listed-x86_64" && -s "$workdir/listed-aarch64" ]]; then
      split=$((split + 1))
      echo "split: $pin cannot match both architectures, because the Alpine v$branch indexes list different builds" >&2
      for architecture in "${architectures[@]}"; do
        echo "  $architecture: $(paste -sd, "$workdir/listed-$architecture")" >&2
      done
      # Only the runtime stage can pin per architecture, so name every RUN
      # that still has this one pin.
      echo "  Dockerfile lines: $(awk -v pin="$branch all $pin" '$1 " " $2 " " $3 == pin { print $4 }' "$workdir/pin-lines" |
        sort -n | paste -sd, -)" >&2
    else
      stale=$((stale + 1))
      echo "stale: $label is no longer in the Alpine v$branch index; it lists" >&2
      printf '%s' "$missing" >&2
    fi
    # Every package with a pin per architecture has one for x86_64.
    if [[ "$scope" == x86_64 && -n "$common" ]]; then
      echo "note: the split of $package is over; replace its pins per architecture with one pin, $common" >&2
    fi
  done < "$workdir/pins"
done < <(cut -d' ' -f1 "$workdir/pins" | LC_ALL=C sort -u)

if [[ "$split" -gt 0 ]]; then
  echo "$split of $total apk pins in $dockerfile cannot match both architectures; do not update them to one version, but follow \"Alpine version splits\" in the maintainer guide" >&2
fi
if [[ "$stale" -gt 0 ]]; then
  echo "$stale of $total apk pins in $dockerfile are stale; update them to the listed versions" >&2
fi
if [[ "$split" -gt 0 || "$stale" -gt 0 ]]; then
  exit 1
fi
echo "all $total apk pins in $dockerfile are current for ${architectures[*]}"
