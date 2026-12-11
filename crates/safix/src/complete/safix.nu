# nushell completion for safix.
#
# Every candidate comes from `safix completions --candidates`, which reads the
# same grammar the command parses with and never prints a declared name that a
# shell would read as syntax. Each line becomes a record; nushell quotes a value
# that needs quoting when it inserts it.

def "nu-complete safix" [spans: list<string>] {
    let lines = (^safix completions --candidates -- ...$spans | complete | get stdout | lines)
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
