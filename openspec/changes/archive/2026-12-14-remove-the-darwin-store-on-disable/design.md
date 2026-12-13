# Design

The removal is shell text in an internal read-only option, `safix.removal`, appended to `postActivation` when `safix.enable` is false.
`postActivation` follows `launchd`, whose fragment already unloads and deletes a daemon the new generation does not declare.
Every step is guarded by a test for what it removes, so a host that never ran the installer prints nothing.
Files are deleted before the unmount is tried, the host identity copy first, so a store macOS refuses to unmount is an empty one.
No overwrite is attempted: a tmpfs frees its pages with the mount, and on APFS an overwrite in place does not reach the blocks a file had.
The removal runs only while the module stays imported; a configuration that drops the import runs nothing of safix's.
