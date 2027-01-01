---
title: "Store and share your first secret"
---

Use an empty directory and a made-up token.
You need [safix, Git, age and sops](../../README.md#install) on Linux or macOS, and Git must know your name and email.
You and a colleague will run the same command without putting the token in a file, in shell history or on the screen.

## Start a project

```sh title="examples/without-nix/first-steps.sh#init"
git init
safix init --user alice
```

Check the plan and answer `y`.
Alice is your name in this example, not a login you need to create.
The first commit declares Alice in `safix.toml` and records who can decrypt each file in `.sops.yaml`.
If you had no age key, safix made one outside the repository.
Keep a protected backup of the private identity.

## Choose who can read the token

Bob runs this on his own machine, outside the project:

```sh title="examples/without-nix/first-steps.sh#recipient"
safix keygen --kind age
```

Ask for the **public recipient** only, one long line starting with `age1`.
Verify the whole line with Bob over a second channel before granting access.
Append this to `safix.toml`, immediately below the existing `[profiles.default]` heading, replacing `$recipient` with that line inside the quotes:

```toml title="examples/without-nix/first-steps.sh#grant"
API_TOKEN = { carried_by = ["alice", "bob"], shared = true }

[users.bob]
recipient = "$recipient"
```

Update the encryption rules and commit them together with the declaration:

```sh title="examples/without-nix/first-steps.sh#policy"
safix fix
git commit -m 'Share API_TOKEN with Bob' -- safix.toml .sops.yaml
```

## Store and use the token

```sh title="examples/without-nix/first-steps.sh#store"
safix set alice api_token
```

Type the token twice at the hidden prompts.
The lower-case name selects the entry; the program receives it as `API_TOKEN`.

```sh title="examples/without-nix/first-steps.sh#use"
safix run --only api_token alice -- sh -c 'test -n "$API_TOKEN" && echo ready'
```

Look for `ready`.
The program checks that the token is present without displaying it.
The write already committed the encrypted file, so there is nothing more to stage:

```sh title="examples/without-nix/first-steps.sh#history"
git log -1 --stat
```

Give Bob a fresh clone through your usual private Git service.
In that clone Bob checks access with his own key:

```sh title="examples/without-nix/first-steps.sh#read"
safix run --only api_token bob -- sh -c 'test -n "$API_TOKEN" && echo ready'
```

If Bob sees `ready`, both of you can use the token.
Removing Bob later cannot undo that access: [replace the token too](../guides/after-removing-access.md).

## Use it on a machine

Choose [a Linux server](../guides/servers-without-nix.md), [a Mac](../guides/macs-without-nix.md) or [NixOS](first-secret.md).
To start with existing values instead, [import a dotenv file](../guides/onboarding-an-existing-project.md).
