## ADDED Requirements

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

#### Scenario: A check whose one test was skipped is not reported as coverage

- **WHEN** the macOS job runs on a runner whose probe refuses
- **THEN** each check whose single test is in `share/safix/envelope-skips` is left out of the build and named in the job summary with the skipped tests
- **AND** the list of those checks is derived from the suite's skip list and the checks' `suiteTest`, not written by hand
