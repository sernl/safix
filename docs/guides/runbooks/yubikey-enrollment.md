---
title: "Runbook: enrolling a YubiKey"
---

## Purpose

This runbook drives `safix enroll` against a real YubiKey, with throwaway values, and records what the card and its tools do.
Every check in this repository drives `ykman` and `age-plugin-yubikey` through a stub, `tests/support/card-stubs.rs`, and none of them runs the real tools, because the real tools act on hardware.
So none of the following has been observed before this runbook is run:

- `ykman` reading the new PUK and the new PIN that safix generated from the pseudo-terminal safix answers on, through `safix __card-session`, and never from your terminal.
- A real card accepting the three provisioning commands, and `age-plugin-yubikey` generating an identity on it under a supplied PIN.
- sops wrapping a data key to a real `age1yubikey1` recipient, and the card alone opening the file afterwards, which is the proof.
- The PIN retry counter after a wrong PIN, a second run against an enrolled card, and a run interrupted at the touch and run again.

A pass is a filled measurements table whose every row matches its expected column.
Where a row's expected column is read from the code rather than from any earlier run, it says so; a different observation there is a finding to report, not a reason to retry.

## Safety first

Read this section before connecting the card.

### Which card

Use a spare YubiKey you are prepared to factory-reset: nothing on its PIV applet may matter to you, and you must be able to lose it.
Never use a card that holds a real identity, and never one whose OTP slot opens a password database.
Unplug every other YubiKey from the machine before step 2, so that a mistyped serial can only reach the spare.

### What the procedure changes on the card

`safix enroll` never addresses the OTP applet.
On the PIV applet, in this order, it does the following.

1. It reads `ykman --device <serial> piv info`, which costs no retry.
   The card is provisioned only when that output reports both the default PIN and the default PUK.
   Any other card keeps its PIN, PUK and management key, and its PIN comes from your custody or from one hidden prompt.
2. Before the card changes, safix commits the new PIN and PUK to your custody as a pending record.
   It then runs `ykman --device <serial> piv access change-management-key --protect --generate -m <factory key> -P 123456 -f`, `change-puk -p 12345678`, and `change-pin -P 123456`.
   After the PUK it commits that the card took it, and after the PIN it commits the record as current.
   The new PUK and PIN are eight random digits each, distinct, and reach `ykman` only through its own hidden prompts.
   The management key is generated on the card, stored on the card under the PIN, and stored nowhere else.
3. It commits a note of the retired slot it is about to use, then runs `age-plugin-yubikey --generate --serial <serial> --name "safix <you> <serial>" --pin-policy once --touch-policy cached --slot <n>`.
   Without `--slot`, `<n>` is the first retired slot the card's report shows empty, which on a reset card is slot 1, PIV slot 82.
   safix never passes the plugin's `--force`, so the key in an occupied slot is kept.
4. Once the identity block is in your identity file, it commits the record without the note.

The card's existing keys are therefore never replaced; its PIN, PUK and management key are replaced only on a card that reports the factory PIN and PUK.

### What is and is not irreversible now, read from the code

None of this has been observed on hardware.

- Every check that needs no change to the card runs before the first change.
  They cover the policies and slot, the enrollment hook, your declaration, an enrolled card, the plugin's release, the card's report, an occupied slot, the staging root, and the custody record.
  A refusal from any of them leaves the card as it was.
- From the first card change on, custody holds every PIN and PUK the card holds.
  A run that stops between changes leaves a pending record, and the next run finishes the card from that record without new values.
- A run that stops after the plugin made the key and before the identity file held its block leaves the slot noted in the record.
  The next run reads that slot's identity back with `age-plugin-yubikey --identity --serial <serial> --slot <n>` rather than generating a second key.
  For a card whose PIN custody does not hold, the note is kept in `$XDG_STATE_HOME/safix/enroll/<serial>`, mode `0600`, holding the serial and the slot.
- The plugin generates the key and then writes its certificate, two separate card operations, and it finds identities only by certificate.
  A run stopped between them leaves a key nothing can read back; the next run generates into the noted slot again, replacing a key nothing was encrypted to.
  Any other slot holding a key without a certificate is left alone, which safix can see only on firmware 5.3 or later, through `ykman piv keys info`.
- `--no-store-pin` on a card that reports its factory PIN is refused with `safix::card_custody_declined`, because it would leave the card holding a PIN nobody holds.
- A wrong PIN costs one of the card's three retries, and the run stops with `safix::card_pin_rejected`.
  A card reset and re-provisioned by hand while your custody still holds a record for its serial is answered with the stale PIN from that record, at the cost of one retry.
- What cannot be undone except by `ykman --device <serial> piv reset -f`, which erases every PIV key on the card: a lost custody record, and a key in a slot nothing records.

### Which plugin runs

The `safix` package appends its own `age-plugin-yubikey` to the end of `PATH`, so a plugin already on your `PATH` wins over it.
A plugin that is not a 0.5 release is refused before the card with `safix::plugin_unsupported`.
Step 1 puts the 0.5.1 plugin from safix's pinned nixpkgs first on `PATH`, which is how to force the packaged one.

### Where plaintext and credentials exist during the run

- The generated PIN and PUK: in safix's memory, written down the pseudo-terminal with its echo off, and in your custody as the entry `card-<serial>-piv-access`, encrypted in the throwaway vault, from before the card takes them.
  They appear on a screen only when you run `safix get` for that entry yourself.
- The identity file `$RUNBOOK/identity/keys.txt`: a throwaway software private key, and the card's stub, which names a card and a slot and is not a key.
- The proof's identity file: the stub alone, in a staging root that is removed when the run ends; on a Mac, with `--allow-disk-staging`, that root is under `$TMPDIR` on disk.
- The throwaway values, encrypted in the vault, and decrypted only into `/dev/null` by the steps below.

### How to back out at each stage

| Stage reached | How to back out |
| --- | --- |
| Before step 5 | `rm -rf "$RUNBOOK"`. The card is as step 3 left it. |
| Step 5 or later | `ykman --device "$SERIAL" piv reset -f`, then `rm -rf "$RUNBOOK"`. |
| A prompt waits for you to type a PIN you have never seen | Press Ctrl-C, type nothing, record it, then back out as above. |

## Prerequisites

Record each of these before step 4.

| Item | Command | Requirement |
| --- | --- | --- |
| Operating system | `sw_vers` on macOS, `uname -sr` on Linux | any; record it |
| safix version | `safix --version` | `safix 0.5.2` or later |
| ykman version | `ykman --version` | record it; 5.9.2 is the version safix's pinned nixpkgs carries |
| age-plugin-yubikey | `command -v age-plugin-yubikey` and `age-plugin-yubikey --version` | 0.5.x, from the path step 1 puts first |
| YubiKey model and firmware | `ykman --device "$SERIAL" info` | record `Device type` and `Firmware version` |
| Smartcard service on Linux | `systemctl status pcscd.socket` | active; on a Mac there is nothing to check |

## Steps

Each step says what to run, what you must see, and when to stop.
A stop means: record what you saw, do not run the next step, and back out as the safety section says.

### 1. Open the working shell

```console
$ nix shell github:sernl/safix/v0.10.0#safix --inputs-from github:sernl/safix/v0.10.0 nixpkgs#age-plugin-yubikey nixpkgs#yubikey-manager
$ export RUNBOOK="$HOME/safix-runbook-card"
$ export SAFIX_AGE_KEY_FILE="$RUNBOOK/identity/keys.txt"
$ export SOPS_AGE_KEY_FILE="$SAFIX_AGE_KEY_FILE"
$ export ME="$(id -un)"
$ case "$(uname)" in Darwin) export STAGING=--allow-disk-staging ;; *) export STAGING= ;; esac
$ safix --version
$ command -v age-plugin-yubikey
$ age-plugin-yubikey --version
$ ykman --version
```

Expected: `safix 0.5.2` or later; a plugin path containing `age-plugin-yubikey-0.5.1`; `age-plugin-yubikey 0.5.1`.
Stop if the plugin is 0.6 or later.

`STAGING` is `--allow-disk-staging` on a Mac and empty on Linux.
On a Mac, if you have a [private tmpfs for your account](../macs-without-nix.md#install-for-one-account) and safix 0.9 or later, leave `STAGING` empty too.
Otherwise the flag permits temporary plaintext on disk; without it the run refuses before the card changes.

Open a second terminal, terminal B, and run the same seven lines there.

### 2. Select the card

```console
$ ykman list --serials
$ export SERIAL=<the one serial printed>
$ ykman --device "$SERIAL" info
```

Expected: exactly one serial.
Record the device type and the firmware version.
Stop if more than one serial is printed.
Run `export SERIAL=...` in terminal B as well.

### 3. Reset the card's PIV applet

```console
$ ykman --device "$SERIAL" piv reset -f
$ ykman --device "$SERIAL" piv info
$ age-plugin-yubikey --list-all
```

Expected:

- `Reset complete. All PIV data has been cleared from the YubiKey.`
- `piv info` shows `WARNING: Using default PIN!`, `PIN tries remaining: 3/3`, `WARNING: Using default PUK!`, `PUK tries remaining: 3/3` and `WARNING: Using default Management key!`.
- No line contains `protected by PIN`, and the plugin lists no identity for this serial.

On firmware older than 5.3, `ykman` cannot report the default-value warnings, and safix then treats the card as provisioned and changes nothing about its access; record what it printed.
Stop if `ykman` answers `Cannot perform PIV reset when FIDO is configured`: this card is not one to use.

### 4. Create the throwaway vault

```console
$ mkdir -p "$RUNBOOK/identity" "$RUNBOOK/vault/safix/users"
$ chmod 700 "$RUNBOOK/identity"
$ cd "$RUNBOOK/vault"
$ git init -q
$ git config user.name "$ME"
$ git config user.email "$ME@localhost"
```

Write `flake.nix`.
It declares no hooks: a flake that leaves `enrollHook` and `onboardingHook` out runs none.

```nix
{
  inputs.safix.url = "github:sernl/safix/v0.10.0";

  outputs =
    { safix, ... }:
    {
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };
    };
}
```

Write your declaration, which is the file enrollment edits, and `secrets.nix`:

```console
$ cat > "safix/users/$ME.nix" <<EOF
{
  flake.safix.users.$ME = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    carries = { };
    private = {
      runbook-token = { };
    };
  };
}
EOF
$ cat > secrets.nix <<EOF
{
  imports = [ ./safix/users/$ME.nix ];
}
EOF
$ git add -A
$ git commit -qm "runbook: throwaway vault"
$ safix keygen
$ R="$(sed -n 's/^# public key: //p' "$SAFIX_AGE_KEY_FILE" | head -n 1)"
$ perl -pi -e "s/age1exampleaaa0+/$R/" "safix/users/$ME.nix"
$ git commit -qam "runbook: the operator's recipient"
$ safix fix
$ git add -A
$ git commit -qm "runbook: recipient policy"
$ safix set "$ME" runbook-token
$ safix check
$ git rev-parse HEAD > "$RUNBOOK/base"
$ cp "$SAFIX_AGE_KEY_FILE" "$RUNBOOK/identity/keys.txt.base"
```

Type `runbook-value-1` twice when `set` prompts.
Expected: `keygen` names a path under `$RUNBOOK/identity`; `set` ends with `committed <hash> — the value is not in the message.`; `check` prints `safix: no drift. The policy, the recipients and the values all agree with the declarations.`
Stop on anything else.

### 5. Enroll from an ordinary shell

In terminal A, record which terminal it is:

```console
$ tty
```

Then run the enrollment.
Do not pipe or redirect it, so that it runs exactly as an operator would run it.

```console
$ safix enroll --serial "$SERIAL" $STAGING "$ME"
$ echo "exit $?"
```

Expected, in this order; the quoted lines are safix's own, except where a tool is named:

1. `safix: <serial> is factory-fresh. Generating a PIN and a distinct PUK and committing them to <you>'s custody as card-<serial>-piv-access before the card is changed.`
2. `a PIN readable by the software identity adds protection only once that identity is retired or absent.`
3. `safix: declaring card-<serial>-piv-access under <you>'s private entries`, then `committed` lines, then `safix: card-<serial>-piv-access (private, owner <you>) -> ...` and a `committed` line for the pending record.
4. `the management key is on the card and nowhere else: PIN possession is management possession, and the PIN is what custody holds.`
5. `ykman`'s prompts as transcript lines: `Enter the new PUK:`, `Repeat for confirmation:`, `Enter the new PIN:`, `Repeat for confirmation:`, each followed by the next within about a second, and you type nothing.
   The management-key command carries the factory PIN and key as options, so it asks nothing.
   Between the PUK and the PIN, a `committed` line records that the card took the PUK.
6. A `committed` line for the record marked current, then `no password-store mirror: no mirror was asked for.`
7. `the PIN is the one <you>'s custody holds for <serial>.`, a `committed` line for the slot note, and `safix: generating an age identity on <serial> for <you>. You will be asked to touch the card.`
8. The plugin's lines `Generating key...` and `Enter PIN for YubiKey with serial <serial> (default is 123456):`, answered without you typing, then `Generating certificate...` and `Please touch the YubiKey`.

When the plugin asks for the touch, do not touch yet.
In terminal B, run:

```console
$ ps -ax -o pid,ppid,stat,tty,command | grep '[a]ge-plugin-yubikey --generate'
```

Expected: one line whose `STAT` column contains `s`, the plugin leading its own session, and whose `TTY` column is not the terminal `tty` printed in terminal A.
Record both.
Then touch the card.

9. `Recipient: age1yubikey1...`, from the plugin.
10. `safix: appended the card's identity to <...>/identity/keys.txt. It holds no private key: the key is on the card and cannot leave it.`, then a `committed` line clearing the slot note.
11. `safix: adding the card to <you>'s recoveryRecipients in safix/users/<you>.nix`, `safix: wrote <...>/.sops.yaml`, sops' own `updatekeys` lines adding the `age1yubikey1` recipient, and `committed` lines.
12. `no clan is declared, so nothing was registered with one.` and `flake.safix.enrollHook is unset, so nothing further ran.`
13. `safix: proving the card opens <file> with no software identity reachable. Touch the card when asked.`
    Touch the card when it blinks.
    If a prompt `Enter PIN for YubiKey with serial <serial>` appears here, it is sops asking on behalf of the plugin, on your terminal, which is expected of a decryption; record that it appeared.
    To answer it, run this in terminal B and type the digits it prints into terminal A:

    ```console
    $ cd "$RUNBOOK/vault" && safix get --reason "runbook proof PIN" "$ME" "card-$SERIAL-piv-access" | sed -n 's/^PIN=//p'
    ```

14. `safix: <serial> is enrolled for <you>.`, the five `What was done` lines, the recipient, and `The proof passed: <file> opened with the card's stub as the only` followed by `identity reachable, which exercised the PIN and the touch.`

`exit 0`.

Stop, press Ctrl-C, and type nothing, if before item 8's touch line any prompt waits for you to type a PIN.
Stop on any line beginning `safix::`.
If item 14 says `The enrollment is INCOMPLETE`, record it and go to step 6 anyway.

### 6. Inspect what the run left

```console
$ ykman --device "$SERIAL" piv info
$ age-plugin-yubikey --list
$ tail -n 8 "$SAFIX_AGE_KEY_FILE"
$ git log --format=%s -n 12
$ git diff "$(cat "$RUNBOOK/base")" -- "safix/users/$ME.nix"
$ safix check
$ safix get --reason "runbook custody shape" "$ME" "card-$SERIAL-piv-access" | sed -E 's/^(PIN|PUK)=.*/\1=<redacted>/'
$ cp "$SAFIX_AGE_KEY_FILE" "$RUNBOOK/identity/keys.txt.after-a"
$ git rev-parse HEAD > "$RUNBOOK/enrolled"
```

Expected:

- `piv info`: no `WARNING: Using default` line, `PIN tries remaining: 3/3`, `PUK tries remaining: 3/3`, `Management key is stored on the YubiKey, protected by PIN.`, and a certificate in slot 82.
- The plugin lists one identity, named `safix <you> <serial>`, with PIN policy once and touch policy cached.
- The identity file ends with comment lines naming `Serial: <serial>, Slot: 1`, the name, `PIN policy: once`, `Touch policy: cached` and the recipient, then one line beginning `AGE-PLUGIN-YUBIKEY-`.
- `git log`, read from the code, holds these subjects, listed here oldest first:
  - `feat(safix): declare custody of <serial>'s PIV access for <you>`
  - `chore(safix): hold the PIV access for <serial> before the card takes it`
  - `chore(safix): record that <serial> took its new PUK`
  - `chore(safix): store the PIV access for <serial> in <you>'s custody`
  - `chore(safix): note that <serial> is generating in retired slot 1`
  - `chore(safix): record that <serial>'s identity is in the identity file`
  - `feat(safix): enroll <serial> as a recovery recipient for <you>`, the newest
  A `chore(safix): re-wrap governed files for ...` commit sits before a `feat` commit when that edit re-wrapped a file; record where they appear.
- The declaration gains `"yubikey-<serial>".key = "age1yubikey1...";` under `recoveryRecipients`, and `card-<serial>-piv-access = { };` under `private`.
- `check` prints `safix: no drift. The policy, the recipients and the values all agree with the declarations.`
- The custody entry is four lines: `PIN=<redacted>`, `PUK=<redacted>`, `STATE=current` and `APPLIED=puk pin`, with no `GENERATING=` line.

Stop on any difference.

### 7. Decrypt with the card alone, and watch the touch policy

```console
$ grep '^AGE-PLUGIN-YUBIKEY-' "$SAFIX_AGE_KEY_FILE" > "$RUNBOOK/identity/card-only.txt"
$ chmod 600 "$RUNBOOK/identity/card-only.txt"
$ SOPS_AGE_KEY_FILE="$RUNBOOK/identity/card-only.txt" safix get --reason "runbook card decrypt" "$ME" runbook-token > /dev/null; echo "exit $?"
```

Run the last line three times: once, again within ten seconds, and a third time after waiting thirty seconds.
Expected: the first run makes the card blink and finishes after the touch with `exit 0`; the second, inside the cached-touch window of fifteen seconds, finishes without a touch; the third asks for a touch again.
Record whether each run also asked for the PIN; with PIN policy once, the card keeps a verified PIN only for one session, and whether a new process is a new session has not been observed.
Then run it once more and do not touch the card; expected a non-zero exit after the card's own wait.

### 8. Enroll the same card again

```console
$ safix enroll --serial "$SERIAL" $STAGING "$ME"; echo "exit $?"
$ git status --short
$ ykman --device "$SERIAL" piv info | grep 'tries'
```

Expected from the code, and observed with the stub card: `safix::card_already_enrolled`, beginning `<serial> is already enrolled for <you>: safix/users/<you>.nix declares it as`.
Its next line is `yubikey-<serial>. Nothing was generated and nothing on the card was changed.`, and two indented command lines that repeat only the proof follow.
Then a non-zero exit, an empty `git status`, and both counters at `3/3`.
No prompt and no touch request appears.

Run the two printed command lines from `$RUNBOOK/vault`, touch the card when it blinks, and record the exit status of the second.
Expected: 0.

### 9. Refusals before the card, and a wrong PIN

Return the card and the vault to their state before enrollment:

```console
$ ykman --device "$SERIAL" piv reset -f
$ cd "$RUNBOOK/vault" && git reset -q --hard "$(cat "$RUNBOOK/base")"
$ cp "$RUNBOOK/identity/keys.txt.base" "$SAFIX_AGE_KEY_FILE"
$ safix enroll --serial "$SERIAL" $STAGING --no-store-pin "$ME"; echo "exit $?"
$ ykman --device "$SERIAL" piv info | grep -c 'WARNING: Using default'
```

Expected: `safix::card_custody_declined`, whose first line is `<serial> reports a factory PIN, so enrolling it means setting a new PIN and`, a non-zero exit, and `3`: the card still reports its three defaults.

Now set the card's PIN and PUK by hand to throwaway values, so that the card is provisioned and your custody holds no record for it:

```console
$ ykman --device "$SERIAL" piv access change-pin -P 123456 -n 11223344
$ ykman --device "$SERIAL" piv access change-puk -p 12345678 -n 55667788
$ ykman --device "$SERIAL" piv info | grep 'PIN tries'
$ safix enroll --serial "$SERIAL" $STAGING --no-store-pin "$ME"; echo "exit $?"
```

Expected first: `PIN tries remaining: 3/3`, then `<serial> is already provisioned, so nothing about its access is changed. Its PIN`, `safix: <serial> is already provisioned. Its PIN is not echoed.` and the prompt `PIN:`.
This prompt is safix's own and the one you answer: type `00000000`.

Expected from the code: the plugin submits it once, prints its own message `Invalid PIN (2 tries remaining before it is blocked)`, and exits non-zero.
safix then refuses with `safix::card_pin_rejected`, beginning `<serial> refused the PIN, or a card tool asked for it again. Nothing further`.

```console
$ ykman --device "$SERIAL" piv info | grep 'PIN tries'
$ git status --short
$ git log --format=%s -n 1
$ cmp "$SAFIX_AGE_KEY_FILE" "$RUNBOOK/identity/keys.txt.base" && echo "identity file unchanged"
```

Expected: `PIN tries remaining: 2/3`, an empty `git status`, `runbook: recipient policy` as the last commit, and `identity file unchanged`.
Stop if the counter is below 2.

### 10. Interrupt a run at the touch, and run it again

Return the card and the vault to their state before enrollment, as at the start of step 9, using its first three lines.
Then run the enrollment, and when the plugin prints `Please touch the YubiKey`, press Ctrl-C in terminal A and then touch the card within fifteen seconds:

```console
$ safix enroll --serial "$SERIAL" $STAGING "$ME"; echo "exit $?"
$ ykman --device "$SERIAL" piv info | grep -E 'Slot|tries'
$ ykman --device "$SERIAL" piv keys info 82
$ safix get --reason "runbook interrupted record" "$ME" "card-$SERIAL-piv-access" | sed -E 's/^(PIN|PUK)=.*/\1=<redacted>/'
$ grep -c '^AGE-PLUGIN-YUBIKEY-' "$SAFIX_AGE_KEY_FILE"
```

Record whether the plugin, which leads its own session, kept running after the Ctrl-C and accepted the touch, and whether `piv info` lists slot 82.
Expected from the code: a non-zero exit; the record holds `STATE=current`, `APPLIED=puk pin` and `GENERATING=1`; and `0` identity lines in the file.

Run the enrollment again:

```console
$ safix enroll --serial "$SERIAL" $STAGING "$ME"; echo "exit $?"
$ age-plugin-yubikey --list
$ safix get --reason "runbook resumed record" "$ME" "card-$SERIAL-piv-access" | sed -E 's/^(PIN|PUK)=.*/\1=<redacted>/'
```

Expected from the code, and observed with the stub card, when slot 82 holds the key and its certificate: no PIN prompt from the plugin, `The proof passed`, and exit 0.
Before the proof, safix prints one line beginning `safix: <serial> holds a key in retired slot 1 that a run started generating` and ending `Reading its identity from the card rather than generating another.`
The plugin then lists one identity for the card, and the record has no `GENERATING=` line.
When slot 82 holds no certificate, the second run prints `safix: retired slot 1 on <serial> was noted by a run that stopped before the card held its certificate.` at the start of a longer line, then generates in slot 1 as step 5 did.
Record which happened, with the `piv keys info 82` output taken before the second run.

### 11. Enroll under other session arrangements

Each run below starts from a reset card and the vault as step 4 left it, using the first three lines of step 9.

Run B, under `script`, which makes the command's shell the leader of a new session on a new terminal:

```console
$ script -q "$RUNBOOK/run-b.log" safix enroll --serial "$SERIAL" $STAGING "$ME"
```

That is the macOS form; on Linux it is `script -q -e -c "safix enroll --serial $SERIAL $STAGING $ME" "$RUNBOOK/run-b.log"`.

Run C, inside a tmux pane: start `tmux`, run the step 1 lines and `export SERIAL=...` in the pane, then `safix enroll --serial "$SERIAL" $STAGING "$ME"`.

Run D, Linux only, with no controlling terminal at all: `setsid -w safix enroll --serial "$SERIAL" "$ME"`.
Ctrl-C does not reach a process without a controlling terminal; to abort it, run `pkill -f 'safix enroll'` in terminal B.

For each run, expected: the same sequence as step 5, the same `ps` observation at the touch, `The proof passed`, and exit status 0.
In run D, a PIN prompt during the proof, if one appears, has no terminal to read from; record what happens.

After run B, check that neither generated credential crossed the transcript, without displaying either:

```console
$ grep -c -F -- "$(safix get --reason "runbook transcript check" "$ME" "card-$SERIAL-piv-access" | sed -n 's/^PIN=//p')" "$RUNBOOK/run-b.log"
$ grep -c -F -- "$(safix get --reason "runbook transcript check" "$ME" "card-$SERIAL-piv-access" | sed -n 's/^PUK=//p')" "$RUNBOOK/run-b.log"
```

Expected: `0` twice.
Stop if either count is not 0, and do not send `run-b.log`.

### 12. Clean up

```console
$ ykman --device "$SERIAL" piv reset -f
$ rm -rf "$RUNBOOK"
$ ykman --device "$SERIAL" piv info
```

Expected: `piv info` shows the three default-value warnings of step 3 again.

## Measurements

Copy this table and fill in the observed column.

| Row | Step | Expected | Observed | Pass or fail |
| --- | --- | --- | --- | --- |
| E0 | Prerequisites | OS, `safix 0.5.2` or later, ykman version, `age-plugin-yubikey 0.5.x`, model and firmware recorded | | |
| E1 | 3 | Reset card reports default PIN, PUK and management key, 3/3 tries, no `protected by PIN` | | |
| E2 | 5 | Four `ykman` prompts and the plugin's PIN prompt answered without typing; no prompt waited | | |
| E3 | 5 | At the touch, the plugin's `STAT` has `s` and its `TTY` differs from terminal A's | | |
| E4 | 5 | Whether the proof asked for the PIN | | |
| E5 | 5 | `The proof passed`, exit 0 | | |
| E6 | 6 | `piv info` after: no default warnings, 3/3 and 3/3, `protected by PIN`, certificate in slot 82 | | |
| E7 | 6 | Identity block appended; custody commits before the enrollment commit, in the order listed; declaration has `"yubikey-<serial>".key` and `card-<serial>-piv-access` | | |
| E8 | 6 | Custody entry is `PIN=`, `PUK=`, `STATE=current`, `APPLIED=puk pin`; `check` reports no drift | | |
| E9 | 7 | Card-only decrypt: touch on first run, none within fifteen seconds, touch again after; PIN asked or not; refusal without a touch | | |
| E10 | 8 | Re-run: `safix::card_already_enrolled` with no prompt; tree clean; 3/3 and 3/3; the printed proof exits 0 | | |
| E11 | 9 | `--no-store-pin` on a reset card: `safix::card_custody_declined`, three default warnings remain | | |
| E12 | 9 | Wrong PIN: `safix::card_pin_rejected`, counter 2/3, nothing written | | |
| E13 | 10 | Interrupted at the touch: whether the plugin kept running; record holds `GENERATING=1`; no identity line | | |
| E14 | 10 | Resumed: identity read back from slot 1 without a second key, or generated again in slot 1 when it held no certificate; `piv keys info 82` before; proof passed; no `GENERATING=` | | |
| E15 | 11 | Run B under `script`: as E2, E3 and E5 | | |
| E16 | 11 | Run B transcript: PIN count 0 and PUK count 0 | | |
| E17 | 11 | Run C in tmux: as E2, E3 and E5 | | |
| E18 | 11 | Run D under `setsid`, Linux only: as E2, E3 and E5, or not applicable | | |
| E19 | 12 | Card back to defaults | | |

## What to send back

Send the filled table, the prerequisite versions, the output of steps 3, 6, 8, 9 and 10, and terminal A's scrollback of step 5.

Redaction rule: never send a PIN, a PUK, a management key, a private key or a decrypted value, and never send `run-b.log` unless both counts in step 11 were 0.
safix's own output names cards, entries, paths and recipients and never a value.
The one exception is a `safix get` line ending in `sed -n 's/^PIN=//p'` or `sed -n 's/^PUK=//p'`, which prints a PIN or PUK on your screen, so cut its output.
From other tools' output, cut any line beginning `AGE-SECRET-KEY-`, and any digits you typed or pasted at a prompt.
The throwaway PIN `11223344` and PUK `55667788` of step 9 are public by construction.
`ykman` output, the plugin's comment lines, `age1yubikey1` recipients and `AGE-PLUGIN-YUBIKEY-` stub lines are public: a stub names a card and a slot and opens nothing without the card.
