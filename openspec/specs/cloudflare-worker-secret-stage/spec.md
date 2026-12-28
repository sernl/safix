# cloudflare-worker-secret-stage Specification

## Purpose

How a secret reaches one Cloudflare Worker that does not have it: staged in a new version that is never deployed by safix, confirmed to follow the version it was built on, and reported as a conflict or as unknown where that cannot be shown.

## Requirements

### Requirement: A Worker's secret is added to an undeployed version

`safix sync cloudflare-worker` SHALL add a secret the Worker does not have only by a merge patch of the Worker's latest version that names that secret alone and asks for no deployment, and SHALL NOT deploy, delete or call the secrets endpoint.
The report SHALL name the version and the command that deploys it, and SHALL NOT say that the secret is in service.

#### Scenario: The name is absent

- **WHEN** a `backup` mapping names `DB` and version 7 is the only one deployed and has no `DB`
- **THEN** version 8 has the bindings of version 7 and `DB` with the value byte for byte
- **AND** version 7 is still the only one deployed
- **AND** the report names version 8 and the command that deploys it

#### Scenario: Two secrets in one run

- **WHEN** two mappings name two absent secrets of one Worker
- **THEN** the second version is built on the first and has both secrets
- **AND** both reports give the command that deploys the second

### Requirement: Nothing but the secret waits in the new version

A Worker whose latest version is not the only one deployed SHALL be refused with `safix::worker_version_undeployed`, and nothing SHALL be sent.
A name in the deployed version SHALL be refused with `safix::secret_store_name_exists`, a name only the latest version has with `safix::worker_secret_staged`, and a name a binding of another kind has with `safix::worker_binding_exists`.

#### Scenario: A gradual deployment

- **WHEN** version 6 serves 90% and version 7 serves 10%
- **THEN** the mapping is refused naming both shares and no patch is sent

#### Scenario: A plain-text variable of the same name

- **WHEN** the latest version has a plain-text binding `DB`
- **THEN** the mapping is refused naming the binding's kind and no patch is sent

### Requirement: The new version is confirmed or reported as a conflict

safix SHALL require that the new version, read by its id, has the number directly after its base, its base's bindings and the secret, that the Worker's list of versions shows the same, and that the base is still the only version deployed.
Where one does not hold the mapping SHALL be refused with `safix::worker_stage_conflict`, naming the version and saying not to deploy it, and nothing further SHALL be sent for that Worker.

#### Scenario: Another version came in between

- **WHEN** another writer makes version 8 after safix read version 7 and safix's patch makes version 9
- **THEN** the mapping is refused saying not to deploy version 9
- **AND** no command that deploys a version is printed

### Requirement: What could not be confirmed is reported as unknown

A lost answer, an unreadable answer and a list that does not show the version within a bounded wait SHALL be refused with `safix::worker_stage_unconfirmed` and never reported as staged or as absent.

#### Scenario: The answer is lost

- **WHEN** the connection breaks after the patch was sent
- **THEN** the mapping is refused saying that a version may have been made
- **AND** a following `safix audit cloudflare-worker` names the version that has the secret

#### Scenario: The list lags

- **WHEN** the list shows the new version on its third reading
- **THEN** the run succeeds

### Requirement: An audit says where a name is

`safix audit cloudflare-worker` SHALL report a name neither the deployed versions nor the latest one has as diverged, and a name one of them has as unjudgeable with the refusal that says whether it is deployed or staged.
A Worker that cannot be read SHALL make its mappings unjudgeable.

#### Scenario: The secret is only staged

- **WHEN** version 8 has `DB` and version 7 is the one deployed
- **THEN** the mapping is unjudgeable with `safix::worker_secret_staged`, naming version 8

### Requirement: A mode that needs a stored value is refused for a Worker

A `cloudflare-worker` mapping whose mode is not `backup` SHALL be refused at evaluation with the reason, and with `safix::store_mode_refused` before any command runs.

#### Scenario: A push is declared

- **WHEN** a mapping declares `safix-to-cloudflare-worker`
- **THEN** `checks.safix-cloudflare-worker-refusals` fails saying that Cloudflare never returns a stored value
- **AND** `safix sync cloudflare-worker` is refused without running curl
