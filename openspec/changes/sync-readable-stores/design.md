# Design

## Context

A target is judged on three questions: whether a value can be read back, whether a write can be kept from replacing somebody else's, and whether a value that was replaced can be found again.
GitLab answers yes, only for a create, and no.
Heroku answers yes, as documented for its API in general and unobserved for config vars, and yes, in the app's releases.
Kubernetes answers yes to the first two.

## Goals and non-goals

- No value is replaced without a refusal that names it, and no error is read as absence.
- An assumption only the live service can settle is checked by the run against what the service answers, and fails into a refusal or a reported conflict.
- Listing the other vars of a Heroku app as undeclared is not a goal, because every answer carries all of them.

## Decisions

### GitLab replaces nothing

`PUT` on a variable takes no condition and GitLab keeps no history, so a push could lose a value for good.
`POST` is refused by a uniqueness rule over key and environment scope.
`backup` uses that alone, and the two modes that replace are refused where they are declared.

GitLab ignores a parameter it does not know or does not grant: a group's `environment_scope` below a paid tier, and `masked_and_hidden` before 17.4.
Its answer to a create says what was made, so that answer is compared with the declaration.
`masked` is sent beside `masked_and_hidden`, so an instance without the second still masks.
Refusing groups with a scope outright was the alternative; it would refuse the paid tiers, where the scope works.

A 404 is absence only with the message for a missing variable, because a project the token cannot see is a 404 as well.

### Heroku's condition is sent and not relied on

The run could ask whether Heroku enforces `If-Match` by sending a change with a condition that must fail.
Where Heroku did not enforce it, that request would itself be an unconditional change to a live app, so no such request is sent.

Instead the newest release's number is read before the vars, and the change is made on the condition of that last read.
Reading the number first matters: a change made between the two reads is then in a release the number leaves out, and is looked at afterwards.
After the change, one release more is safix's own; where there are more, each one's vars are compared with what was read and what was sent.
A release that held anything else is reported as the one that still has the replaced value.

### One change for an app

Every change restarts the app.
`converge` hands an endpoint the pushes that share an answer of `Endpoint::together`, and takes one result for each, so a mapping keeps its own verification and its own outcome.
A var that moved, or a value that cannot be sent, is left out and refused alone.
A change Heroku refuses is refused for every var in it, because Heroku does not say which one it was about in a form safix could quote.
Writing each var by itself would isolate that, at the price of a restart for each.

### Kubernetes: the version in the patch

A merge patch that names `metadata.resourceVersion` is refused by the API server where the version is another.
`kubectl create` is refused where the Secret exists.
Neither is sent again: what the run compared is no longer there, so the next run has to compare.
After safix's own write to a Secret with several mapped keys, the new version is read, and each remaining key is held to what this run first read there.

## Risks

- Heroku may not list a release at once: the vars are then set and the run reports `safix::store_write_contested`, which is noisy and loses nothing.
- GitLab's wording of a taken key may change: the create is then reported by its status and nothing is written.
- A group variable declared for one environment reaches all of them on a tier without scopes, before safix can say so; the guide says to try such a mapping with a value that is no secret.
