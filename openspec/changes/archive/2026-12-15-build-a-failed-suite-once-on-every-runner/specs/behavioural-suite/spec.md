## MODIFIED Requirements

### Requirement: A test the machine cannot give the generator envelope is a recorded skip, and a failure where the envelope is required

A test that runs a generator fragment SHALL ask the runtime's own envelope probe, through the built binary, whether the envelope can be applied here.
Where it cannot, the test SHALL be skipped with a line naming it, and the whole-suite run SHALL print how many were skipped and which.
Where `SAFIX_TEST_REQUIRE_SANDBOX` is set the skip SHALL be a failure, and every linux check SHALL set it.

#### Scenario: A machine that cannot apply the envelope skips with a record

- **WHEN** the suite runs where the runtime's probe refuses with `sandbox_unavailable` and the requirement is not set
- **THEN** each test that runs a fragment prints `skipped for want of the envelope: <target>::<test>` and runs nothing further
- **AND** `checks.safix-integration` prints the count of those lines and their names, and keeps them in `share/safix/envelope-skips`

#### Scenario: A run that requires the envelope fails rather than skipping

- **WHEN** the same run has `SAFIX_TEST_REQUIRE_SANDBOX` set
- **THEN** each of those tests fails, naming itself and the requirement

#### Scenario: The skip is decided by the probe and not by the platform

- **WHEN** a test decides whether to skip
- **THEN** the decision is the refusal code of a `safix generate` run over a script generator, and neither the operating system's name nor a CI variable
- **AND** any outcome other than success or `sandbox_unavailable` fails the test

#### Scenario: A probe run that fails for another reason fails every test that asks with its output

- **WHEN** the probe's `safix generate` run ends in neither a mint nor `sandbox_unavailable`
- **THEN** every test in that binary that asks fails with the run's exit status and its output
- **AND** none of them fails with a poisoned once-cell in place of that output

#### Scenario: A check whose one test was skipped is not reported as coverage

- **WHEN** the macOS job runs on a runner whose probe refuses
- **THEN** each check whose single test is in `share/safix/envelope-skips` is left out of the build and named in the job summary with the skipped tests
- **AND** the list of those checks is derived from the suite's skip list and the checks' `suiteTest`, not written by hand

#### Scenario: A failing suite is built once on the macOS job

- **WHEN** `checks.safix-integration` fails on the macOS job
- **THEN** the suite and every check whose derivation has the suite among its inputs are left out of the build and named in the job summary
- **AND** every other check is built, and the job fails for that first failure whatever a later build of the suite would have answered

#### Scenario: A failing suite is built once on a linux job

- **WHEN** `checks.safix-integration` fails on either linux job, where the envelope is required
- **THEN** the suite and every check whose derivation has the suite among its inputs are left out of the build and named in the job summary, together with any check this runner leaves out for want of a hypervisor
- **AND** every other check is built, and the job fails for that first failure rather than at the job's time limit
