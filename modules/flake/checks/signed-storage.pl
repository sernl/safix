use strict;
use warnings;
use File::Find qw(find);

# Count raw capabilities, not fs calls: a root can be passed to a subprocess
# or aliased long before a read. A second use in an approved function fails too.
my %reviewed = (
    # Personal config, destination fences and external store exclusions.
    'access/mod.rs:begin' => 2, 'deliver/destination.rs:inside' => 2,
    'foreign.rs:locate' => 1, 'foreign.rs:refuse_governed' => 3,
    'bridge.rs:clan_directory' => 1,
    # Enumerate names, inspect fences and policy; never parse an unsigned stray.
    'check.rs:fenced' => 2, 'check.rs:findings' => 3,
    'check.rs:orphaned_files' => 1, 'check.rs:policy' => 1,
    'check.rs:recovery' => 1, 'check.rs:vault_relocation' => 2,
    'prune.rs:run' => 1, # deletion of undeclared companions only
    # Declaration files, policy, tracked paths and fresh projections.
    'declaration_file/edit/target.rs:checked_path' => 2,
    'declaration_file/edit/target.rs:fresh' => 2,
    'declaration_file/edit/target.rs:load' => 5,
    'declaration_file/edit/target.rs:require_tracked' => 1,
    'declaration_file/edit/target.rs:target' => 1,
    'declaration_file/edit/target.rs:write' => 3,
    'host/mod.rs:deliver' => 1, 'init.rs:run' => 3, 'import.rs:declare' => 5,
    'adduser.rs:refuse_existing' => 1, 'adduser.rs:run' => 6,
    'adduser.rs:write_scaffold' => 1, 'rotate.rs:scaffold' => 6,
    'group.rs:regenerate_policy' => 3, 'group.rs:run' => 6,
    'group.rs:stage_membership' => 2, 'fix.rs:write_policy' => 3,
    # Enrollment reads the declaration and stages the already signed rewrap.
    'enroll/mod.rs:checked_hook' => 1, 'enroll/mod.rs:commit_declaration' => 7,
    'enroll/mod.rs:declaration' => 1, 'enroll/mod.rs:preflight' => 1,
    # Git status/staging and Nix shell setup, not the generator's dependencies.
    'generate.rs:preflight' => 1, 'generate.rs:command' => 1,
    'generate.rs:prepare_fragments' => 1, 'import.rs:plan' => 1,
    'import.rs:delete_source' => 1, 'migrate/declared.rs:run' => 2,
    'set.rs:refuse_bad_repository_state' => 1, 'set.rs:run_committing' => 1,
    'set.rs:run_missing_among' => 1, 'set.rs:value_changed' => 1,
    # Relocation takes its source from the session, except in unsigned projects.
    'fix.rs:named_move' => 1, 'fix.rs:relocate_document' => 1,
    'fix.rs:converge' => 1, 'fix.rs:heads' => 4,
    # Merging authenticates Git stages and both tips, not worktree contents.
    'merge/mod.rs:publish_with_policy' => 1, 'merge/mod.rs:run' => 2,
    'merge/mod.rs:merge_outer_rules' => 3,
    'merge/repository.rs:vault' => 1, 'merge/vault.rs:pointer' => 1,
);

my %seen;
sub inspect {
    my $file = $File::Find::name;
    $file =~ s{^\./}{};
    return unless $file =~ /\.rs$/;
    return if $file =~ m{^(?:signing/|workspace[./]|git\.rs$)};
    open my $input, '<', $_ or die "$file: $!";
    local $/;
    my $text = <$input>;
    $text =~ s{//[^\n]*}{}g;
    # Comparisons, scratch boundaries and the compiler's staging trees never
    # supply document bytes. Git identity and operation probes use metadata.
    $text =~ s{(?:self\.)?workspace\.vault_root\(\)\s*[!=]=\s*(?:self\.)?workspace\.root\(\)}{}g;
    $text =~ s{(?:set_floor|author_identity|operation_in_progress|current_dir)\((?:self\.)?workspace\.(?:vault_)?root\(\)\)}{}g;
    $text =~ s{\b(?:staging|tree|files|store|first|second|self\.0)\.root\(\)}{}g;
    my $fn = 'module';
    while ($text =~ m{
        \bfn\s+(\w+)|
        (?:\.|Workspace::)\s*(?:(?:vault_root|root)\s*\(\s*\)|(?:absolute|read_relative|discover_roots)\s*\()|
        \bcommit_(?:written_files|two_roots)\s*\(|
        \b(?:join|read|read_to_string|open|write|create)\s*\(\s*&?(?:\w+\.)*(?:placement|governed)\.
    }gx) {
        if (defined $1) { $fn = $1; next }
        $seen{"$file:$fn"}++;
    }
}
find(\&inspect, '.');
my %all = (%reviewed, %seen);
my $bad = 0;
for my $site (sort keys %all) {
    next if ($reviewed{$site} // 0) == ($seen{$site} // 0);
    warn "$site: expected ", ($reviewed{$site} // 0), " raw access(es), saw ", ($seen{$site} // 0), "\n";
    $bad = 1;
}
die "Use Workspace::vault_absolute for documents and commit_documents for writes.\n" if $bad;
