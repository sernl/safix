# bash completion for safix.
#
# Every candidate comes from `safix completions --candidates`, which reads the
# same grammar the command parses with and never prints a declared name that a
# shell would read as syntax. Read one literal candidate at a time; file names
# may contain whitespace, quotes or shell syntax.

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

    COMPREPLY=()
    local files=0 commands=0 candidate
    while IFS= read -r candidate; do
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
    done < <(command safix completions --candidates -- "${line[@]}" 2>/dev/null)
    if ((files)); then
        while IFS= read -r candidate; do
            COMPREPLY+=("$candidate")
        done < <(compgen -f -- "$current")
        if type compopt >/dev/null 2>&1; then
            compopt -o filenames 2>/dev/null
        fi
    fi
    if ((commands)); then
        while IFS= read -r candidate; do
            COMPREPLY+=("$candidate")
        done < <(compgen -c -- "$current")
    fi
    if ((${#COMPREPLY[@]} == 1)) && [[ ${COMPREPLY[0]} == *= ]] && type compopt >/dev/null 2>&1; then
        compopt -o nospace 2>/dev/null
    fi
    return 0
}

complete -F _safix safix
