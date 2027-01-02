use strict;
use warnings;
use File::Find qw(find);

# Count raw capabilities, not fs calls: a root can be passed to a subprocess
# or aliased long before a read. A second use in an approved function fails too.
my %reviewed = (
    # Raw streams, terminal probes and child output, including test fixtures.
    'cli/abort.rs:foreground:terminal' => 1,
    'cli/abort.rs:note_blocking_stdout:terminal' => 1,
    'cli/abort.rs:restore_blocking_stdout:terminal' => 2,
    'cli/complete/mod.rs:candidates:terminal' => 1,
    'cli/credential.rs:answer:terminal' => 1,
    'cli/credential.rs:cargo_plugin:terminal' => 1,
    'cli/credential.rs:not_a_terminal:terminal' => 1,
    'cli/delivery.rs:env_command:terminal' => 2,
    'cli/json/mod.rs:emit:terminal' => 2,
    'cli/json/mod.rs:write_output:terminal' => 2,
    'cli/main.rs:get:terminal' => 1,
    'cli/main.rs:get_elsewhere:terminal' => 1,
    'cli/main.rs:provider_command:terminal' => 2,
    'cli/main.rs:reveal:terminal' => 1,
    'cli/main.rs:write_output:terminal' => 2,
    'cli/merge.rs:ask:terminal' => 2,
    'cli/merge.rs:confirm_recipients:terminal' => 1,
    'cli/output.rs:flush:terminal' => 2,
    'cli/output.rs:to_stdout:terminal' => 1,
    'cli/output.rs:write:terminal' => 2,
    'cli/output.rs:write_all:terminal' => 2,
    'cli/prompt.rs:echoed_line:terminal' => 1,
    'cli/prompt.rs:plain_line:terminal' => 1,
    'cli/prompt.rs:scaffold:terminal' => 1,
    'cli/prompt.rs:unechoed_line:terminal' => 1,
    'cli/tty.rs:module:terminal' => 1,
    'cli/tty.rs:the_prompt_opens_the_device_this_module_names:terminal' => 1,
    'core/deliver/redact.rs:wait:terminal' => 2,
    'core/enroll/mod.rs:terminal_present:terminal' => 2,
    'core/enroll/pty.rs:lead_session:terminal' => 1,
    'core/generate.rs:of:terminal' => 2,
    'core/identity.rs:configure_pinentry:terminal' => 2,
    'core/sandbox.rs:the_darwin_profile_grants_no_terminal_device:terminal' => 1,
    'core/secret_store/curl.rs:ready:terminal' => 1,
    # Probe whether stderr is a terminal for store timeouts and prompts;
    # no stream content is read.
    'core/store_process.rs:new:terminal' => 1,
    'core/terminal.rs:ask:terminal' => 1,
    'core/terminal.rs:ask_on:terminal' => 1,
    'core/terminal.rs:line:terminal' => 1,
    # Personal config, destination fences and external store exclusions.
    'access/mod.rs:begin' => 2, 'deliver/destination.rs:inside' => 2,
    'foreign.rs:locate' => 1, 'foreign.rs:refuse_governed' => 3,
    'bridge.rs:clan_directory' => 1,
    # Enumerate names, inspect fences and policy; never parse an unsigned stray.
    'check.rs:fenced' => 2, 'check.rs:findings' => 3,
    'check.rs:orphaned_files' => 1, 'check.rs:policy' => 1,
    'check.rs:recovery' => 1, 'check.rs:vault_relocation' => 2,
    # Inspect vault and declaration roots for unreferenced generated records;
    # only remove listed paths and commit their deletion.
    'prune.rs:run' => 4, 'prune.rs:remove' => 3,
    # Declaration files, policy, tracked paths and fresh projections.
    'declaration_file/edit/target.rs:checked_path' => 2,
    'declaration_file/edit/target.rs:fresh' => 2,
    'declaration_file/edit/target.rs:load' => 5,
    'declaration_file/edit/target.rs:require_tracked' => 1,
    'declaration_file/edit/target.rs:target' => 1,
    'declaration_file/edit/target.rs:write' => 3,
    # Restore only the declaration text an unsuccessful approval changed.
    'declaration_file/edit/target.rs:restore' => 2,
    # Only probe whether the generator sandbox can start in the project.
    'add.rs:require_tools' => 1,
    # Compare declaration text in both trees and regenerate policy; signing
    # reviews resolved rules before the staged session writes any values.
    'add.rs:run' => 4,
    # TOML text supplies edits only; review the resolved removal before publication.
    'declaration_file/edit/removal.rs:remove_person' => 2,
    # Resolve a local declaration path or probe the scaffold, not a value.
    'declaration_file/edit/target.rs:addition' => 4,
    # Nix source positions select a tracked module; they cannot authorize a write.
    'declaration_file/edit/target.rs:user_module' => 2,
    # Check Git status and commit the exception only; it grants no access.
    'exposure.rs:accept' => 3,
    # Unsigned exposure history drives reminders, never reader or value selection.
    'exposure.rs:load_reporting' => 2,
    # Write only the advisory list, not the signed documents it refers to.
    'exposure.rs:save' => 2,
    # Old policy anchors classify a possible key loss, not the new recipients.
    'exposure/readers.rs:load' => 1,
    # Locate both repositories for recovery before opening the signed session.
    'removeuser/mod.rs:open' => 1,
    # Probe plan existence solely to suggest reviewing the machine.
    'removeuser/mod.rs:reminder' => 1,
    # Git author is an extra self-removal veto, not proof of signing authority.
    'removeuser/mod.rs:review' => 1,
    # Write the new routing policy to the proposal, then sign the removal.
    'removeuser/mod.rs:run' => 1,
    # Splice and parse Nix source in the proposal, subject to signing review.
    'removeuser/native.rs:apply' => 2,
    # Tracked Nix files supply candidate edits, not document contents or grants.
    'removeuser/native.rs:edit' => 2,
    # Clone clean repositories and remap declarations; the clone is not a
    # verified value source. Signed reads still go through the session.
    'stage.rs:new' => 4,
    # Compare Git tips and transfer proposed bytes without interpreting them;
    # the session has already signed the writes and readers verify them again.
    'stage.rs:publish' => 6,
    # Proof reads signed roster, plan and statement records; Bundle verifies
    # their signatures and binds them to the actual document bytes.
    'host/proof.rs:prepared' => 2,
    'init.rs:run' => 3, 'import.rs:declare' => 5,
    'adduser.rs:refuse_existing' => 1, 'adduser.rs:run' => 6,
    'adduser.rs:write_scaffold' => 1, 'rotate.rs:scaffold' => 6,
    # Check declaration, policy and exposure paths for conflicts before
    # editing the membership declaration; resolved changes need approval.
    'group.rs:regenerate_policy' => 3, 'group.rs:run' => 4,
    'group.rs:commit' => 3, # the staged membership and regenerated policy
    'group.rs:stage_membership' => 2, 'fix.rs:write_policy' => 3,
    # Enrollment reads the declaration and stages the already signed rewrap.
    'enroll/mod.rs:checked_hook' => 1, 'enroll/mod.rs:commit_declaration' => 7,
    'enroll/mod.rs:declaration' => 1, 'enroll/mod.rs:preflight' => 1,
    # Rotation checks Git status and repairs only journalled ciphertext and
    # statement paths. Scripts use the project root to resolve Nix tools.
    'service_rotation/journal.rs:finish' => 3,
    # Use the Git author for commit attribution only, not signer selection.
    'service_rotation/journal.rs:commit' => 1,
    # Restore or finish only declarations matching the journal's digests.
    'service_rotation/journal.rs:finish_declarations' => 1,
    # Bind staged files and the prior vault pointer to the private journal;
    # comparing bytes for recovery does not authorize them as signed inputs.
    'service_rotation/journal.rs:publish_files' => 2,
    # Check the outer tip and gitlink before rolling back the exact vault diff.
    'service_rotation/journal.rs:undo_vault_commit' => 2,
    # The vault root scopes path and Git checks. Comparing it with the project
    # root only labels a path error; unsafe paths, conflicts, dirty files or
    # a Git operation can stop rotation, never supply a credential or script.
    'service_rotation/mod.rs:act' => 1,
    # Probe only the companion's existence, even after a declaration was removed.
    'service_rotation/mod.rs:refuse_replacement' => 1,
    # Distinct roots mean push the declaration HEAD after the vault HEAD.
    # Git reads each branch's upstream, not working-tree values or rules.
    'service_rotation/rollout/mod.rs:push' => 3,
    'service_rotation/scripts.rs:command' => 1, 'service_rotation/scripts.rs:new' => 1,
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
my $crate = 'core';
sub inspect {
    my $file = $File::Find::name;
    $file =~ s{^\./}{};
    return unless $file =~ /\.rs$/;
    open my $input, '<', $_ or die "$file: $!";
    local $/;
    my $text = <$input>;
    $text =~ s{//[^\n]*}{}g;
    my $scope = 'module';
    while ($text =~ m{
        \bfn\s+(\w+)|
        \b(?:e?print(?:ln)?|dbg)\s*!|
        \b(?:stdout|stderr)\s*\(\s*\)|
        "/dev/tty"|
        \boutput::(?:Stdout|Stderr)\b
    }gx) {
        if (defined $1) { $scope = $1; next }
        $seen{"$crate/$file:$scope:terminal"}++;
    }
    return if $crate eq 'cli' || $file =~ m{^(?:signing/|workspace[./]|git\.rs$)};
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
if (my $cli = shift) {
    chdir $cli or die "$cli: $!";
    $crate = 'cli';
    find(\&inspect, '.');
}
my %all = (%reviewed, %seen);
my $bad = 0;
for my $site (sort keys %all) {
    next if ($reviewed{$site} // 0) == ($seen{$site} // 0);
    warn "$site: expected ", ($reviewed{$site} // 0), " raw access(es), saw ", ($seen{$site} // 0), "\n";
    $bad = 1;
}
die "Use Workspace for document access and terminal or output for messages.\n" if $bad;
