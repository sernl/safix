# A successful test binary alone is insufficient: it may have skipped an
# unavailable tool. Require a row for every applicable case and provider.
BEGIN {
    FS = OFS = "\t"
    print "target", "case", "platform", "result"
    split("keepassxc pass gopass passage openbao sops-file age-dotenv ejson", targets, " ")
    host = platform
    if (distribution) platform = platform "/" distribution
    for (i in targets) {
        target = targets[i]
        if (distribution && (target == "ejson" || (target == "passage" && distribution != "alpine") ||
            (distribution == "debian" && target ~ /^(openbao|gopass)$/))) {
            print target, "all", platform, "not packaged; see upstream releases"
        } else require_store(target, "")
    }
    if (host ~ /-linux$/) {
        require_store("secret-service", "gnome/")
        require_cases("secret-service", "gnome/", "locked")
        if (!distribution) {
            require_store("secret-service", "keepassxc/")
            require_cases("secret-service", "gnome/", "unlocked-session size-boundary uncertain-write")
            require_cases("secret-service", "keepassxc/", "size-boundary locked silent late-unlock")
        }
    } else {
        print "secret-service", "all", platform, "not applicable: Linux session service"
    }
    require_cases("keepassxc", "", "wrong-password")
    if (!distribution) require_cases("pass", "", "uncertain-write")
    if (distribution != "debian") require_cases("openbao", "", "sealed tls/namespace")
    if (!distribution) require_cases("openbao", "", "tls/unknown-ca tls/wrong-name non-renewable denied-read expired-session")
}

function require_cases(target, prefix, cases,    names, i) {
    split(cases, names, " ")
    for (i in names) expected[target, prefix names[i]] = 1
}

function require_store(target, prefix,    modes, names, i) {
    modes = target "-to-safix"
    if (target != "ejson") {
        modes = modes " safix-to-" target " backup two-way"
        require_cases(target, prefix, "binary")
        if (!distribution) require_cases(target, prefix, "competing-write")
    } else {
        print target, "writes", platform, "not applicable: read-only; faults interrupt decrypt"
        print target, "binary", platform, "not applicable: JSON strings require UTF-8; see nul"
    }
    split(modes, names, " ")
    for (i in names) require_cases(target, prefix names[i] "/", "absent create unchanged change both-changed")
    require_cases(target, prefix, "missing-client empty long non-ascii multiline trailing-lf field-like nul")
    if (distribution) return
    require_cases(target, prefix, "private-channels moved renamed")
    require_cases(target, prefix "client/", "before during after lost readonly full")
    if (target ~ /^(keepassxc|secret-service|age-dotenv)$/) require_cases(target, prefix, "duplicate")
    else print target, "duplicate", platform, "not applicable: one resolved path or key, not a search"
    if (target != "openbao") print target, prefix "expired-session", platform, "not applicable: no bearer session"
    if (target !~ /^(keepassxc|openbao|secret-service)$/) print target, "locked/wrong-password", platform, "key-based store; no database password or lock operation"
}

{
    if (NF != 5 || $1 != "STORE" || !(($2, $3) in expected) || $4 != host || $5 !~ /^(pass|exact|refused before write)$/) {
        print "Unexpected store result:", $2, $3, $4 > "/dev/stderr"
        failed = 1
        next
    }
    delete expected[$2, $3]
    print $2, $3, platform, $5
}

END {
    for (item in expected) {
        split(item, key, SUBSEP)
        print "Missing store result:", key[1], key[2], platform > "/dev/stderr"
        failed = 1
    }
    if (failed) exit 1
    if (distribution != "debian") print "openbao", "tls/staging", platform, (host ~ /-macos$/ ? "private disk-backed test directory" : "tmpfs")
}
