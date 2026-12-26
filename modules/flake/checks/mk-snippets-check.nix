# Holds the code blocks of one document against the example files they name.
#
# ── what a block has to carry ──
# A fenced block whose info string starts with `nix` must name its source as
# `title="<examplesName>/<path>"`, optionally with `#<region>` appended.
# An untitled nix block fails, naming the document line it opens on: a snippet
# nothing resolves is a snippet nothing evaluated, which is the state this
# check exists to make impossible.
#
# A caller whose document has its nix blocks evaluated nowhere passes
# `untitledNix = true`, and only the titled blocks are held; a document with no
# titled block at all still fails.
#
# A `console`, `toml` or `sh` block is held the same way when it carries a
# title, and is left alone when it does not. A titled `console` block is a
# command sequence with its output: its `$ ` lines, with the prompt removed,
# must be the named region line for line, and every other line is output the
# document shows and the check does not compare. A `toml` or `sh` block is
# compared whole, as a nix block is.
#
# ── how a region is resolved ──
# A region is the lines strictly between `# --8<-- [start:<region>]` and
# `# --8<-- [end:<region>]`, the mkdocs-snippets convention, so a site
# generator can include the identical range later. Marker lines are dropped
# from what is compared — from a whole file as well as from a region — and
# nothing else is. The comparison is a byte diff afterwards, which is the
# point: the example files are formatted by this repository's formatter and
# the blocks are copied out of them, so whitespace drift is drift.
#
# ── why this is a derivation over two paths ──
# Its inputs are the document and the example tree and nothing else, so it
# re-runs when either moves and not when the rest of the repository does. It
# needs no nix evaluation of the example: each caller names the check that is
# the evaluation, and this one is about the text.
#
# A plain function file rather than an option, for the reason
# `./mk-structural-check.nix` gives.
pkgs:
{
  name,
  document,
  documentName,
  examples,
  examplesName,
  description,
  untitledNix ? false,
}:
let
  inherit (pkgs) lib;
in
pkgs.runCommand "safix-${name}"
  {
    inherit document examples;
    nativeBuildInputs = [
      pkgs.gawk
      pkgs.diffutils
    ];
    meta.description = description;
  }
  ''
    set -euo pipefail
    mkdir -p blocks
    : > index

    # Split the document into one file per block of a held language. A
    # fence in any other language is skipped whole, so its closing fence
    # is never read as an opening one.
    awk '
      /^```/ {
        info = substr($0, 4)
        if (info ~ /^(nix|console|toml|sh)/) {
          n++
          out = sprintf("blocks/%03d.body", n)
          printf "" > out
          printf "%03d\t%d\t%s\n", n, NR, info >> "index"
          while ((getline) > 0) {
            if ($0 ~ /^```[ \t]*$/) break
            print $0 >> out
          }
          close(out)
        } else {
          while ((getline) > 0) {
            if ($0 ~ /^```[ \t]*$/) break
          }
        }
        next
      }
    ' "$document"

    if [ ! -s index ]; then
      echo "${name}: ${documentName} has no nix, console, toml or sh block at all; the extractor read nothing."
      exit 1
    fi

    ${lib.optionalString untitledNix ''
      if ! grep -q 'title="' index; then
        echo "${name}: ${documentName} titles no block; the check would hold nothing."
        exit 1
      fi
    ''}
    extract() {
      local file="$1" region="$2"
      if [ -z "$region" ]; then
        awk '!/^[[:space:]]*# --8<-- \[(start|end):/' "$file"
      else
        awk -v r="$region" '
          $0 ~ "^[[:space:]]*# --8<-- \\[start:" r "\\][[:space:]]*$" { inside = 1; found = 1; next }
          $0 ~ "^[[:space:]]*# --8<-- \\[end:" r "\\][[:space:]]*$" { inside = 0; next }
          inside && /^[[:space:]]*# --8<-- \[(start|end):/ { next }
          inside { print }
          END { if (!found) exit 3 }
        ' "$file"
      fi
    }

    status=0
    while IFS="$(printf '\t')" read -r num lineno info; do
      body="blocks/$num.body"
      title=$(printf '%s\n' "$info" | sed -n 's/.*title="\([^"]*\)".*/\1/p')
      kind=''${info%%[ \{]*}

      if [ -z "$title" ]; then
        if [ "$kind" = nix ] && [ -z "${lib.optionalString untitledNix "1"}" ]; then
          echo "${documentName}:$lineno: nix block carries no title=\"${examplesName}/<path>\"."
          status=1
        fi
        continue
      fi

      if [ "$kind" = console ]; then
        sed -n 's/^\$ //p' "$body" > "$body.commands"
        body="$body.commands"
      fi

      case "$title" in
        ${examplesName}/*) ;;
        *)
          echo "${documentName}:$lineno: title \"$title\" names no file under ${examplesName}/."
          status=1
          continue
          ;;
      esac

      rest=''${title#${examplesName}/}
      region=""
      case "$rest" in
        *"#"*)
          region=''${rest#*#}
          rest=''${rest%%#*}
          ;;
      esac

      source="$examples/$rest"
      if [ ! -f "$source" ]; then
        echo "${documentName}:$lineno: ${examplesName}/$rest does not exist."
        status=1
        continue
      fi

      if ! extract "$source" "$region" > expected; then
        echo "${documentName}:$lineno: ${examplesName}/$rest marks no region '$region'."
        status=1
        continue
      fi

      if ! diff -u --label "$title" --label "${documentName}:$lineno" expected "$body"; then
        if [ -n "$region" ]; then
          echo "${documentName}:$lineno: block differs from region '$region' of ${examplesName}/$rest."
        else
          echo "${documentName}:$lineno: block differs from ${examplesName}/$rest."
        fi
        status=1
      fi
    done < index

    if [ "$status" -ne 0 ]; then
      echo ""
      echo "${name}: a ${documentName} block and the example it names disagree."
      echo "Copy the example file's region into the block, or fix the example and rerun."
      exit 1
    fi

    touch $out
  ''
