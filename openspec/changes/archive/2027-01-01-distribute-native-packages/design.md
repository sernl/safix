# Package the standalone command

## Context

The flake already builds three standalone archives and the workflow compares two builds of each before publication.

## Decisions

Use nFPM from the pinned nixpkgs to package the contents of each Linux archive without running a compiler or a maintainer script.
Generate the manual from command help rather than maintaining another command list.
Require only tools available in both distribution families and document upstream SOPS and hybrid age separately.
Use an attested release to update the tap in a reviewed commit rather than give a publisher permission to run repository code.
Test the independent nixpkgs expression against a published source tag, not the flake’s build wrapper.

## Risks and trade-offs

Homebrew installs under a login account, so machine services still need separately verified, administrator-owned copies.
Developer ID signing changes the executable and adds a timestamp, so only a separate ZIP goes to Apple.
The original archive remains the reference for reproducibility and Homebrew.
