# Design

## Context

The `fly` and `cloudflare` targets create a secret where the service refuses a create of a name that exists.
Vercel fits that shape with a wider notion of a name.
A Worker's secrets do not: every request that adds one replaces it where it exists, so the protection has to come from staging the change and checking it.

## Goals / Non-Goals

**Goals:**

- No value another writer set is lost, whatever the service does that its documentation does not say.
- A report claims what was confirmed and no more.

**Non-Goals:**

- Deploying a version, deleting a version or a secret, or replacing a value.
- Dispatch namespaces, Pages projects and Vercel's custom environments.

## Decisions

### A Worker's secrets are a target of their own

`cloudflare-worker` has another address, another permission, another report and other refusals than `cloudflare`.
One target with two shapes of store half would make every rule of either conditional.

### One version for each secret, each built on the one before

The engine writes one mapping at a time.
Sending all of a Worker's secrets in one change would need the engine to hand an adapter a batch, for a saving of a few requests.
The versions form a chain, and the last one holds every secret of the run, so one command deploys them all.
The Worker's state is read again only before the first; a later one is checked against the version safix made itself.

### The chain is confirmed once, after the last write

Cloudflare's list of versions has been measured minutes behind.
The engine asks each adapter for its `unconfirmed` writes after the last one, and the adapter names those that turn out not to hold, which the engine reports as refused.
Waiting after every write would multiply the wait by the number of secrets.
The wait is bounded, and its end is reported as unknown and never as success.

### Bindings are compared as well as numbers

The number of the new version shows that nothing came between.
Comparing the bindings also catches a service that replaces them instead of merging, which no documentation excludes in words.

### A staged value is `updated`

The outcome words are shared by every target and are a stable field of the reports.
A new word would make every consumer that knows the old ones treat a successful write as unknown.
The optional field `staged` carries what is special about it.

### Overlap is judged by the store's own notion of a name

A shared-layer hook, `occupies`, says whether a listed name takes a mapping's place.
It is equality for the other create-only targets and shared environments with an equal branch for Vercel.
The same rule refuses two mappings that name one variable, in both resolvers.

### A listing has to say that it is whole

Vercel can withhold production variables from a token and pages its listing.
An answer that withholds, continues or does not mention either is refused, because absence is what permits a create.

## Risks / Trade-offs

- A race on a Worker that leaves no trace in the numbers, the bindings, the list or the deployment is not found. Nothing is deployed either way, and the guide says so.
- A run can wait minutes for Cloudflare's list. It says so on standard error.
- Until the staged version is deployed, `wrangler secret put` is refused for the Worker and the next upload inherits the secret. The help and the guide say so before the first run.
- Vercel's code for a variable that exists is taken from reports. An unknown code is an error and never read as a name that exists or as absence.
