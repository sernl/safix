# bash completion for safix.
#
# Every candidate comes from `safix completions --candidates`, which reads the
# same grammar the command parses with and never prints a declared name that a
# shell would read as syntax. Candidates are read with `mapfile -t` into an
# array: never through `eval`, and never through an unquoted substitution that
# would split or glob them.

_safix() {
    local current
    local -a line
    if declare -F _get_comp_words_by_ref >/dev/null; then
        # bash-completion joins the words bash split at `=` and `:` again.
        local cword
        local -a words
        _get_comp_words_by_ref -n =: -c current -w words -i cword
        line=("${words[@]:0:cword}" "$current")
    else
        local text=${COMP_LINE:0:COMP_POINT}
        read -r -a line <<<"$text"
        if [[ -z $text || $text == *[[:space:]] ]]; then
            line+=("")
        fi
        current=${line[${#line[@]}-1]}
    fi
    # Bash replaces only the part of the word after the last `=` or `:`.
    local head=${current%"${current##*[=:]}"}

    local -a lines
    mapfile -t lines < <(command safix completions --candidates -- "${line[@]}" 2>/dev/null)

    COMPREPLY=()
    local files=0 commands=0 candidate
    for candidate in "${lines[@]}"; do
        if [[ $candidate == ":files" ]]; then
            files=1
            continue
        fi
        if [[ $candidate == ":commands" ]]; then
            commands=1
            continue
        fi
        candidate=${candidate%%$'\t'*}
        COMPREPLY+=("${candidate#"$head"}")
    done
    if ((files)); then
        local -a paths
        mapfile -t paths < <(compgen -f -- "$current")
        COMPREPLY+=("${paths[@]}")
        compopt -o filenames 2>/dev/null
    fi
    if ((commands)); then
        local -a names
        mapfile -t names < <(compgen -c -- "$current")
        COMPREPLY+=("${names[@]}")
    fi
    if ((${#COMPREPLY[@]} == 1)) && [[ ${COMPREPLY[0]} == *= ]]; then
        compopt -o nospace 2>/dev/null
    fi
    return 0
}

complete -F _safix safix
