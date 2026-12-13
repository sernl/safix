# nushell completion for safix.
#
# Every candidate comes from `safix completions --candidates`, which reads the
# same grammar the command parses with and never prints a declared name that a
# shell would read as syntax. Each line becomes a record; nushell quotes a value
# that needs quoting when it inserts it.
#
# nushell reads the keyboard itself while a completer runs, so Ctrl-C cannot
# stop an evaluation here as it can in bash, zsh and fish. The deadline bounds
# how long a Tab can hold the line instead: an evaluation still running after
# SAFIX_COMPLETION_DEADLINE seconds, ten unless set, is killed and offers
# nothing.

def "nu-complete safix" [spans: list<string>] {
    let deadline = ($env.SAFIX_COMPLETION_DEADLINE? | default "10")
    let lines = (with-env { SAFIX_COMPLETION_DEADLINE: $deadline } {
        ^safix completions --candidates -- ...$spans | complete | get stdout | lines
    })
    let named = ($lines | where {|line| $line != ":files" and $line != ":commands" and $line != "" } | each {|line|
        let parts = ($line | split row "\t")
        if ($parts | length) > 1 {
            { value: ($parts | first), description: ($parts | last) }
        } else {
            { value: ($parts | first) }
        }
    })
    if ($lines | any {|line| $line == ":files" or $line == ":commands" }) and ($named | is-empty) {
        null
    } else {
        $named
    }
}

@complete "nu-complete safix"
export extern "safix" [...arguments: string]
