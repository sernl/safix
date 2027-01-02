## A rotation was interrupted in 0.10

First compare `git rev-parse HEAD` with the expected commit from a trusted source and check which password the service accepts.
If either is uncertain, stop: a real rollback produces the same refusal.

In a signed project on 0.10.0 or 0.10.1, a read during an interrupted service rotation could make the clone remember a version that recovery later undid.
This can happen even if you read another secret in the same file.
After recovery, `safix get` reports `safix::signing_refused` and says a newer version was seen.
Upgrading prevents a repeat but does not clear a version the clone already remembers.

Once you have verified the restored state, `safix --allow-older get alice token` permits a single read without changing trust.
For a lasting repair, an authorized signer must review and sign the restored file named in the refusal, then check that an ordinary read succeeds:

```sh
safix sign secrets/safix/users/alice/secrets.yaml
safix get alice token > /dev/null
```
