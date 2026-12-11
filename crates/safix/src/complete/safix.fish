# fish completion for safix.
#
# Every candidate comes from `safix completions --candidates`, which reads the
# same grammar the command parses with and never prints a declared name that a
# shell would read as syntax. A command substitution splits on newlines and
# expands nothing, and fish escapes what it inserts.

function __safix_candidates
    set -l tokens (commandline -xpc) (commandline -ct)
    for line in (command safix completions --candidates -- $tokens 2>/dev/null)
        if test "$line" = ":files"
            __fish_complete_path (commandline -ct)
        else if test "$line" = ":commands"
            __fish_complete_command (commandline -ct)
        else
            printf '%s\n' $line
        end
    end
end

complete -c safix -f -a '(__safix_candidates)'
