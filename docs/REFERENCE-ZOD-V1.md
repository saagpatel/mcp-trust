# Reference dependency inputs, Zod v1

The future reference inputs use Everything 1.0.0 and Zod 4.6.7. The archived
GitHub and GitLab servers are excluded because their schemas depend on Zod 3.
Everything 1.0.0 is a new evaluated subject. Its previous results cannot
establish the new subject's grade or behavior.

The original source inputs remain recoverable from Git commit
`10e98a308f9268a8a76ef7601c30b698e83616fe` at the original paths
`docker/refresh/locks/reference/package.json` and
`docker/refresh/locks/reference/package-lock.json`. Their SHA-256 values are
`720af7651c861b8acdd1e364ad2d053dd4c977b14ba2dcbcbbc919f124edd7a6` and
`5a861d077102b2c79c4a692e0ffca6ce1aab877dc4e48b3d6e59f1fcd1a170e2`,
respectively. Older qualification receipts retain their original bindings.
The v138 receipt has its own earlier lock digest.

The new input tag is `mcp-trust-scan:reference-zod-v1`. The existing
reference scan plan and adopted policy retain the historical image identity.
The new tag has no adopted qualification, prepared artifact, or scan authority.
The existing artifact descriptor still binds the old lock and therefore fails
validation for the new lock. Do not substitute the new tag or transfer grades.
Preparing artifacts, qualifying the image, and adopting any new subject require
separate authority and fresh evidence. The publication and refresh decision
remains NO_GO.

## Remaining scoped overrides

The archived server dependencies still require scoped compatibility overrides.
The SDK pins address the older SDK dependencies of the remaining archived
servers. EverArt's UUID override stays scoped to that server. The filesystem
overrides select the previously reviewed glob and minimatch versions for its
older dependency ranges. Revalidate these constraints when their parents change.
The prior manifest records the associated advisory references.

The future inputs retain the pinned Node 22 image. Everything 1.0.0 uses
Zod 4 and retains the SDK 1.x interface. The existing Dockerfile and preparation
paths remain aligned. Fresh artifact preparation and qualification require
separate authority and must preserve the historical artifact evidence.
