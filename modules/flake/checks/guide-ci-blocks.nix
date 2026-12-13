# `safix-guide-ci-blocks`: every YAML block of docs/guides/ci.md is the region
# of .github/workflows/guide-ci.yml it names, so the guide shows exactly the
# jobs that workflow runs on a real runner.
#
# ── what a block has to carry ──
# A fenced block whose info string starts with `yaml` must name its region as
# `title=".github/workflows/guide-ci.yml#<name>"`, after the `title=`
# convention `./mk-snippets-check.nix` holds nix blocks to. An untitled YAML
# block fails, naming the guide line it opens on, and so does a region of the
# workflow that no block shows.
#
# ── how a region is resolved ──
# A region is the lines strictly between `# guide: begin <name>` and
# `# guide: end <name>`. Lines from `# guide: runner only begin` through
# `# guide: runner only end` are dropped: they stand up on the runner what the
# guide assumes its reader already has, a throwaway identity and repository and
# a build of the checkout. One spelling is then replaced,
# `steps.identity.outputs.key` by `secrets.SAFIX_CI_AGE_KEY`, because the
# workflow has no repository secret to read the identity from. Nothing else is
# changed, and the comparison is a byte diff.
#
# ── severity: three drills, all observed ──
# Changing `--scope server` to `--scope web` in the guide's deploy block fails
# naming `docs/guides/ci.md:<line>` and the region. Observed.
# Dropping the `title=` from the drift block fails naming that block's line.
# Observed.
# Renaming the workflow's `drift` region fails naming the region the guide
# asks for. Observed.
{
  perSystem =
    { pkgs, ... }:
    {
      checks.safix-guide-ci-blocks =
        pkgs.runCommand "safix-guide-ci-blocks"
          {
            guide = ../../../docs/guides/ci.md;
            workflow = ../../../.github/workflows/guide-ci.yml;
            nativeBuildInputs = [
              pkgs.gawk
              pkgs.diffutils
            ];
            meta.description = "every YAML block of the CI guide is the guide-ci workflow region it names";
          }
          ''
            set -euo pipefail
            mkdir blocks
            : >index

            awk '
              /^```/ {
                info = substr($0, 4)
                if (info ~ /^yaml/) {
                  n++
                  out = sprintf("blocks/%03d", n)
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
            ' "$guide"

            if [ ! -s index ]; then
              echo "docs/guides/ci.md has no YAML block at all; the extractor read nothing."
              exit 1
            fi

            region() {
              awk -v r="$1" '
                $0 ~ "^[[:space:]]*# guide: begin " r "[[:space:]]*$" { inside = 1; found = 1; next }
                $0 ~ "^[[:space:]]*# guide: end " r "[[:space:]]*$" { inside = 0; next }
                !inside { next }
                /^[[:space:]]*# guide: runner only begin[[:space:]]*$/ { skipping = 1; next }
                /^[[:space:]]*# guide: runner only end[[:space:]]*$/ { skipping = 0; next }
                skipping { next }
                { gsub(/\$\{\{ steps\.identity\.outputs\.key \}\}/, "''${{ secrets.SAFIX_CI_AGE_KEY }}"); print }
                END { if (!found) exit 3 }
              ' "$workflow"
            }

            status=0
            : >shown
            while IFS="$(printf '\t')" read -r num lineno info; do
              title=$(printf '%s\n' "$info" | sed -n 's/.*title="\([^"]*\)".*/\1/p')
              case "$title" in
                .github/workflows/guide-ci.yml#*) ;;
                *)
                  echo "docs/guides/ci.md:$lineno: YAML block carries no title=\".github/workflows/guide-ci.yml#<region>\"."
                  status=1
                  continue
                  ;;
              esac
              name=''${title#*#}
              echo "$name" >>shown
              if ! region "$name" >expected; then
                echo "docs/guides/ci.md:$lineno: .github/workflows/guide-ci.yml marks no region '$name'."
                status=1
                continue
              fi
              if ! diff -u --label "$title" --label "docs/guides/ci.md:$lineno" expected "blocks/$num"; then
                echo "docs/guides/ci.md:$lineno: block differs from region '$name' of .github/workflows/guide-ci.yml."
                status=1
              fi
            done <index

            for name in $(sed -n 's/^[[:space:]]*# guide: begin \([a-z-]*\)[[:space:]]*$/\1/p' "$workflow"); do
              if ! grep -qx "$name" shown; then
                echo ".github/workflows/guide-ci.yml: region '$name' is shown by no block of docs/guides/ci.md."
                status=1
              fi
            done

            if [ "$status" -ne 0 ]; then
              echo ""
              echo "safix-guide-ci-blocks: the CI guide and the workflow that runs it disagree."
              echo "Copy the workflow region into the block, or change both together."
              exit 1
            fi
            touch "$out"
          '';
    };
}
