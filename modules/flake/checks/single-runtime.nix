# The claims that were never comparisons, held to one runtime.
#
# These attributes are what survived `modules/flake/checks/differential.nix`,
# whose nineteen modes ran the shell runtime and the rust one against each other
# on standard output, standard error, exit status and effect on the repository.
# Fifteen of those modes asserted that two runtimes said the same thing about
# something, which is a claim with no successor once there is one runtime; the
# thing itself is asserted against a literal by the checks in `./cli.nix`.
#
# Four of them asserted something about the rust runtime in its own right and
# were only ever incidentally comparative, so they keep their claims and lose the
# `differential-` infix: `safix-abort-residue`, `safix-value-pipe`,
# `safix-syscall-proof` and `safix-channel-drills`. `safix-memory-backing`,
# `safix-bridge-transfer` and `safix-bridge-audit` have no differential ancestor
# and are here because they are the same shape of claim rather than because
# anything was retired into them.
#
# Each is one test target of the integration suite, because each is a single
# claim made of several windows or several channels and splitting it across
# attributes would leave an attribute asserting a fragment.
#
# `safix-channel-drills` is the one that keeps every other check on this flake
# honest, and is the last thing that should ever be deleted rather than the
# first: without it the suite is a page of assertions nobody has watched fail,
# which is the failure mode a green suite is best at hiding.
{ ... }:
{
  perSystem =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    let
      integration = import ./integration.nix { inherit pkgs; };

      claim = name: target: integration.runOne config.checks.safix-integration name target "";
    in
    {
      checks = {
        # An interrupted write, in each of the four windows it has: waiting for
        # the value, waiting for the confirmation, under a signal that is not
        # SIGINT, and waiting for sops while it holds the candidate document open.
        # Each is held to the status the signal implies, a repository identical to
        # the one the run found, no candidate document beside the target, and the
        # value in no file under the repository or the temporary directory.
        #
        # The fourth window is a fixture rather than a race: sops signals the
        # runtime from inside it and then finishes normally, which is what the
        # retired mode did through a pidfile.
        safix-abort-residue = claim "safix-abort-residue" "abort_residue";

        # A run whose reader closed the pipe, held to what an interrupt at the
        # same write leaves: status 141, no panic, and a repository and source
        # that hold all of the run or none of it. Each run gets a pipe whose read
        # end was closed before it started, so nothing here is a race.
        safix-closed-stream = claim "safix-closed-stream" "closed_stream";

        # The value's path into sops, read off the sops process itself: never
        # argv, so never a process listing, and never the environment, so never
        # /proc/<pid>/environ. The run has to succeed and the value has to come
        # back out, or the silence would hold just as well over a runtime that
        # sent sops nothing.
        safix-value-pipe = claim "safix-value-pipe" "value_pipe";

        # Every plaintext byte a `set` and a `generate` write, observed at the
        # system call and held to going down a pipe. `safix-value-pipe` shows the
        # two routes the value did not take; this shows the one it did, and
        # carries its own drill — a runtime writing a plaintext value to a regular
        # file has to be caught, and caught by the pipe assertion rather than
        # incidentally by the residue sweep.
        #
        # The same reading covers the envelope's other half: a fragment's open of
        # a file in the repository, refused by the kernel, observed here rather
        # than in the runtime that would be the thing lying about it.
        #
        # `strace` needs ptrace, which is a linux capability and has no darwin
        # equivalent: `dtruss` needs system integrity protection disabled, which a
        # build sandbox cannot do. The check exists on both platforms and the
        # suite's non-linux half says what it did not do, because a claim that
        # quietly stops being made on a platform is a claim nobody decided to stop
        # making.
        safix-syscall-proof = claim "safix-syscall-proof" "syscall_proof";

        # The suite shown to fail. One mutation per channel — a line added to
        # standard output, a line added to standard error, a changed exit status, a
        # file left in the repository, a value left in the temporary directory —
        # each of which must be caught, and caught by its own channel rather than
        # incidentally by another.
        #
        # The exit status is the channel this form has to assert deliberately: two
        # runtimes that exit differently differ whether or not anybody names the
        # channel, and with one runtime there is nothing to differ from unless the
        # status is recorded and compared.
        safix-channel-drills = claim "safix-channel-drills" "channel_drills";

        # Both bridge directions end to end against a clan that records what it
        # was handed: the value on a pipe and in no argument vector, the read
        # taking raw bytes rather than a terminal rendering, a second run writing
        # nothing, and each refusal for its own reason. The stub states why
        # stubbing clan is permitted where stubbing sops is not.
        safix-bridge-transfer = claim "safix-bridge-transfer" "bridge";

        # The report over the same declarations, which is a separate claim from
        # the transfer rather than more of it: a mapping whose two sides hold
        # different values is a finding naming the mapping and neither value, one
        # whose sides agree is not, and a mapping the caller cannot decrypt is a
        # finding rather than a mapping quietly left out. That last one is what
        # keeps a clean report meaning the mappings agree instead of meaning the
        # ones this operator could open agree.
        safix-bridge-audit = claim "safix-bridge-audit" "audit";

        # The two-way convergence itself, over the stubbed clan: all four
        # outcome classes together, because each is a window onto the same
        # claim — `bridge_sync::converge` reads both sides against the last
        # recorded agreement and never writes without having read first — and
        # splitting them across attributes would leave an attribute asserting a
        # fragment, the reasoning `safix-bridge-transfer` and `safix-bridge-audit`
        # already apply above. Each outcome is held again on its own, with its
        # own drill, by the `safix-bridge-sync-*` checks in `./cli.nix`.
        #
        # Recording the agreement before the value it describes has landed, or
        # writing either when nothing converged, fails this on
        # `neither_side_holding_anything_is_unchanged_and_writes_nothing` and on
        # the two bootstrap tests' two-separate-commits assertions; picking a
        # side by fiat instead of refusing when both moved fails it on
        # `both_sides_holding_different_values_with_no_agreement_is_a_conflict`.
        safix-bridge-sync-converge = claim "safix-bridge-sync-converge" "bridge_sync";

        # `Workspace::discover`'s two-root resolution and the
        # vault-is-a-git-repository refusal: the four
        # `SAFIX_VAULT_ROOT`/`vaultDeclared` combinations, both mismatch
        # refusals, and the plain-directory and subdirectory-of-a-repository
        # cases held apart rather than collapsed into one message. Resolving
        # `vault_root` to `root` whenever either signal is set, or merging the
        # two git-repository refusals into one, turns this red.
        safix-vault-workspace = claim "safix-vault-workspace" "vault_workspace";

        # What a declared vault must not disturb: nix
        # evaluation, git author identity, and the onboarding and enroll
        # hooks all stay at `declaration_root` regardless of `vault_root`.
        # The stubbed evaluator itself refuses an evaluation naming any root
        # but the declaration one, so routing any of these four sites through
        # `vault_root` turns this red rather than merely untested.
        safix-vault-invariants = claim "safix-vault-invariants" "vault_invariants";

        # `edit`, `get`, `sync clan` and `sync keepassxc` each read a
        # vault-rooted document — the four call sites that moved from
        # `absolute`/`read_relative` to
        # `vault_absolute`/`read_vault_relative`. Reverting any one of the
        # four to the declaration-rooted accessor turns this red on that
        # site alone.
        safix-vault-reads = claim "safix-vault-reads" "vault_reads";

        # Runtime reversibility over opaque paths: a dropped
        # carrier is reported as the same revocation whether the audience's
        # physical path is readable or opaque-hex-shaped, because
        # `check.rs`'s shared/stray logic and `refOfElement` are never fed a
        # physical name in either mode. Reintroducing a parse of
        # `placement.file`'s structure anywhere on that path turns this red.
        safix-vault-opaque-names = claim "safix-vault-opaque-names" "vault_opaque_names";

        # The vault's disposable creation rules:
        # `encrypt` and `updatekeys` reach a vault-rooted document through a
        # scratch `--config` rendering that never survives the run, on
        # normal return, on a forced sops failure, and on a signal mid-call,
        # and `check` reports a vault's missing `.gitignore` entry for it.
        # Staging the rules outside `vault_root`, or leaving the scratch file
        # unregistered with the sweep, turns this red.
        safix-vault-scratch-rules = claim "safix-vault-scratch-rules" "vault_scratch_rules";

        # The vault-first commit order and its half-landed refusal: a forced
        # declaration-root commit failure
        # reports the vault commit's id and completes on a retry with no
        # second vault commit, and a single-root operation still commits
        # once with no trailer. Committing the declaration root first, or
        # repeating the vault commit on retry, turns this red.
        safix-vault-commit-ordering = claim "safix-vault-commit-ordering" "vault_commit_ordering";

        # The opaque-aware migration and its rollback: a populated readable
        # fixture migrates into a vault with
        # every leaf decrypting to the same plaintext and every physical
        # name matching the opaque form the placements declare, the rollback
        # restores the readable layout, and an interrupted relocation leaves
        # the destination absent for a re-run to complete. Skipping the
        # already-present-destination check, or carrying the readable name
        # across instead of re-encrypting, turns this red.
        safix-vault-migration = claim "safix-vault-migration" "vault_migration";

        # The lock-bump disclosure: the exact
        # `nix flake update <name>` line when the declaring
        # flake's lock file settles on exactly one input matching the vault
        # root, the general phrasing when it names none or more than one,
        # and silence when no vault is declared. Naming an input on an
        # ambiguous or absent match, or disclosing anything with no vault
        # declared, turns this red.
        safix-vault-lock-bump = claim "safix-vault-lock-bump" "vault_lock_bump";

        # `safix install`, driven as an activation drives it: the schema mode
        # over absent documents, the two check modes disagreeing over one
        # manifest, an unknown mode, an unknown version, an unknown field, a
        # full user-mode install with generation rotation and pruning, the dry
        # run, the host's own dry-activation signal, the one-subprocess-per-
        # document count, the destructive branch at the store root, and the
        # committed fixture manifest beside a mutation of it. One claim of
        # several windows, so the whole target runs rather than one test of it,
        # the way `safix-bridge-sync-converge` does.
        #
        # Its drills: making `CheckMode::Manifest` decrypt turns the two-tier
        # disagreement red; ignoring `NIXOS_ACTION` turns exactly the
        # dry-activation test red on the symlink having moved. The booted-host
        # half of the same sequence is `safix-installer-vm`, which is where
        # mounting, chowning and restart propagation are measured — none of
        # which a test process may do, and all of which the manifest's own
        # `userMode` field omits here.
        safix-install = claim "safix-install" "install";

        # The bitwarden target, whole: the sixteen claims `./cli.nix` names one
        # at a time plus the seven no per-mode entry names —
        # `sync_bitwarden_narrows_to_this_target` and
        # `bare_sync_converges_bitwarden_alongside_the_others`, which are the
        # dispatch pair that dropping the target's keyword arm or its `sync`
        # block reddens;
        # `the_refresh_happens_once_before_the_first_read`, which is the other
        # half of `safix-bitwarden-stale`'s claim and stays green under the
        # drill that reddens it;
        # `no_master_password_or_value_travels_argv_or_env`, which drives the
        # unlock on a pseudo-terminal and is the master password's own channel
        # claim where `safix-bitwarden-session` is the session key's;
        # `audit_refuses_on_a_failed_refresh_exactly_as_sync_does`, which is
        # what holds audit and sync to one contract rather than to two that
        # resemble each other; and both lock claims — a run that found the
        # client unlocked leaves it so, and a run that unlocked it locks it
        # exactly once, last.
        #
        # `crates/safix/tests/bitwarden.rs` needs no `[[test]]` entry in
        # `crates/safix/Cargo.toml`: test targets there are auto-discovered and
        # only the support binaries are declared, so the compiled suite installs
        # this target to `$out/bin/bitwarden` through the existing
        # `modules/flake/rust.nix` path with no change of its own. Stated here so
        # the next reader does not go looking for one.
        #
        # No real-binary counterpart exists or will: `../checks/bitwarden.nix`'s
        # header records that absence and the measurement that would unblock a
        # `services.vaultwarden` VM node.
        safix-bitwarden-suite = claim "safix-bitwarden-suite" "bitwarden";

        # The picker, whole: the six claims `./cli.nix` names one at a time
        # plus the three no per-mode entry names — an interrupt mid-selection
        # exiting 130 with the terminal's attributes back, a preview staging
        # nothing and leaving no staging root behind, and a suppressed preview
        # decrypting nothing at all. Removing the signal-path restore leaves
        # every guard-path check green and turns the interrupt one red, which
        # is why the whole target is claimed here as well as per mode.
        #
        # `crates/safix/tests/picker.rs` needs no `[[test]]` entry in
        # `crates/safix/Cargo.toml`: test targets there are auto-discovered
        # and only the six support binaries are declared, so the compiled
        # suite installs this target to `$out/bin/picker` through the existing
        # `modules/flake/rust.nix` path with no change of its own.
        #
        # On every platform: a picker opens `/dev/tty`, so the run has to lead
        # a session that has claimed the test's pseudoterminal, and the harness
        # does that through the runtime's own session leader rather than
        # util-linux's `setsid --ctty`, which darwin does not ship.
        safix-picker = claim "safix-picker" "picker";
      }
      # The tmpfs rule, held against the kernel's own mount table rather than
      # against the probe that enforces it. The drill that exercises the refusal
      # used to select its disk-backed directory by asking that probe which
      # candidate was disk-backed, so a probe answering "memory-backed" for
      # everything made the selection find nothing and the drill report itself
      # skipped — a check that stopped asserting without failing. The two
      # readings are now compared mount by mount, and each direction has to be
      # present or a probe stuck at either answer would agree with the machine.
      #
      # linux only, and for the reason the comparison itself gives: both
      # directions have to be present or it proves nothing, and darwin has no
      # memory-backed mount to supply one of them — `memory_backed` recognises
      # linux's tmpfs and ramfs magic numbers and refuses to guess at anything
      # else. Present there, the check could assert only the disk-backed half and
      # would pass a probe stuck at "disk-backed", which is the exact defeat it
      # exists to catch, so it is absent rather than half-made. What darwin
      # guarantees instead is the refusal, and that is asserted by
      # `staging::tests::establishment_answers_the_mounts_it_found`, which is
      # red-capable on both platforms.
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-memory-backing = claim "safix-memory-backing" "memory_backing";
      };
    };
}
