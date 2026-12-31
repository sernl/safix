use strict;
use warnings;

my ($docs) = @ARGV;
open my $table, '<', "$docs/reference/cli/password-managers.md" or die $!;
my %expected;
while (<$table>) {
    next unless /^\| \x60([a-z0-9-]+)\x60 \| \[(Real store|Experimental: real client|Experimental: imitation)\]\(\.\.\/\.\.\/guides\/([a-z0-9-]+)\.md\) \|/;
    my ($word, $label, $guide) = ($1, $2, $3);
    die "duplicate evidence: $word\n" if exists $expected{$word};
    my $experimental = $label ne 'Real store';
    $expected{$word} = $experimental;
    next unless $experimental;
    open my $page, '<', "$docs/guides/$guide.md" or die "$guide: $!";
    my $heading = join '', map { scalar <$page> // '' } 1 .. 8;
    die "$guide: missing experimental label for $word\n"
        unless $heading =~ /^> \*\*Experimental:\*\* .*\x60\Q$word\E\x60/m;
}

# The grammar test ties each list to the registered targets. Use the other
# command's list so a missing sync row cannot hide a missing table row.
for my $verb (qw(audit sync)) {
    open my $help, '-|', 'safix', $verb, '--help' or die $!;
    my ($inside, %seen);
    while (<$help>) {
        $inside = 0 if /^$/;
        if ($inside && /^  ([a-z0-9-]+)\b/) {
            my $word = $1;
            die "missing evidence for $word\n" unless exists $expected{$word};
            $seen{$word} = 1;
            die "wrong experimental label for $word\n"
                if $verb eq 'sync' && $expected{$word} ne /\[experimental\]/;
        }
        $inside = 1 if /^\S+ the targets \S+$/;
    }
    close $help or die "safix $verb --help failed\n";
    die "no targets in $verb help\n" unless %seen;
    for my $word (keys %expected) {
        die "$word missing from $verb help\n" unless $seen{$word};
    }
}
