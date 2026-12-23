# Request mutation catalogue

This catalogue defines the operators a generator uses to derive neighbouring
scenarios from a base scenario. Each neighbour changes the request of one
step and is recorded against the real API. Operators are chosen from the
request's protobuf descriptor (field kind, `google.api.field_behavior`,
`google.api.resource_reference`, well-known types) and from the API
Improvement Proposals (AIPs) for standard fields and methods. No operator
names a field or message of a particular service. AIP numbers below are
cited from memory and should be checked once against google.aip.dev.

## Terms

- **Site**: a step whose `rpc` short method equals `rpc_under_test`. Every
  site in a base scenario is a candidate; the step ID is part of the key.
- **Path**: a proto field path inside the site's request, such as
  `resource.labels` or `policy.bindings.members`. Repeated message fields are
  entered through their first element only. Map values are leaves.
- **Allowed path**: a path the policy lists under the method's `fields`.
  This document reads the list as exact, except that an entry ending in
  `.*` also allows its subpaths, a listed map allows any key, and a listed
  repeated field allows any element. Candidates are enumerated only on
  allowed paths.
- **Free tail**: the part of a resource-name string after the longest
  prefix that the corpus and policy fix. For a name under the run prefix
  this is everything after `${RUN}-<slug>-` in the last literal ID segment,
  or the final segment when the policy pattern ends in `/*`.
- **Create-shaped**: an AIP-133 method `Create<X>` whose new resource ID
  is in a `<x>_id` string field or in the `name` of the body resource.
  "The ID" below means that field. **Delete-shaped**: AIP-135 `Delete<X>`.
- **Well-known string types**: Duration, Timestamp and FieldMask, which
  protojson writes as JSON strings. Operators that write `{}` skip them.
- **Set / unset**: whether the base request populates the path. For
  implicit-presence proto3 scalars, unset and zero are the same request.

## Operators

Tier 1 covers AIP standard fields and methods and `field_behavior`. Tier 2
covers well-known types and structural kinds. Tier 3 covers generic scalar
edges. A variant index counts the literal values from 0, left to right.

| id | Tier | Applies when | Change (literal values) | Probes | Site |
|----|------|--------------|-------------------------|--------|------|
| `field-clear` | 1/3 | any set field; tier 1 if `REQUIRED`, else tier 3 | remove the field | required-field validation, error text and check order (AIP-203, AIP-193) | set |
| `message-empty` | 2 | singular message field, not a well-known string type | set to `{}` | presence vs. content validation, oneof with no arm | both |
| `output-only-set` | 1 | `OUTPUT_ONLY` field of a resource in the request | string `zz-output-only`; Timestamp `2001-01-01T00:00:00Z`; integer `1` | ignore vs. reject of output-only input (AIP-203) | unset |
| `name-missing` | 1 | resource-name field (`resource_reference`, or AIP-122 `name`/`parent`/`resource`) | append `-zz404` to the free tail of the final segment (variant 0) or of the parent segment (variant 1, nested names only) | NOT_FOUND text for child vs. parent, permission-before-existence order (AIP-211) | set |
| `name-id-case` | 1 | as `name-missing`, free tail contains `[a-z]` | uppercase the ASCII letters of the free tail | ID case sensitivity | set |
| `child-id-literal` | 1 | resource name whose pattern ends in `/{collection}/{id}` below another collection | replace the last segment with `0`, `-1`, `9999`, `zz` | child ID parsing and numeric range | set |
| `create-id-collide` | 1 | create-shaped site; an earlier step created a resource of the same type | set the ID to that resource's ID | ALREADY_EXISTS (AIP-133) | set |
| `create-id-charset` | 1 | create-shaped site | append `_`, `.`, `~` to the ID; drop the free tail so the ID ends in `-` | ID character set (AIP-122) | set |
| `create-id-length` | 1 | create-shaped site; run-ID length known (see Open questions) | pad the free tail with `z` to total ID lengths 63, 64, 255, 256 | ID length limit | set |
| `page-size-edge` | 1 | AIP-158 `page_size` | `-1`, `1`, the largest value the policy allows (`1000` if unbounded) | page-size validation and clamping | both |
| `page-token-bogus` | 1 | AIP-158 `page_token` | `zz-not-a-token`, `AAAA` | token validation error | both |
| `filter-variants` | 1 | AIP-160 `filter`, not pinned by a policy equality | `(`, `zz_unknown_field = "x"`, `create_time > "2000-01-01T00:00:00Z"` | filter parser and unknown-field errors | both |
| `etag-stale` | 1 | AIP-154 `etag` (string or bytes) | string: `zz-not-an-etag`, `"0000000000000000"` (with the quotes); bytes: `AAAAAAAAAAA=` | malformed vs. stale etag (ABORTED or FAILED_PRECONDITION) | both |
| `etag-current` | 1 | AIP-154 `etag`; an earlier step's response for the same resource has `etag` | `${steps.<latest such id>.response.etag}` | conditional success path | unset |
| `mask-path-unknown` | 1 | AIP-134 `update_mask` | append path `zzUnknownField` | unknown mask path error (AIP-161) | set |
| `mask-path-output-only` | 1 | `update_mask`; resource has an `OUTPUT_ONLY` field | append the lowest-numbered such field | output-only path in mask | set |
| `mask-path-immutable` | 1 | `update_mask`; resource has an `IMMUTABLE` field | append the lowest-numbered such field | immutable field update | set |
| `mask-path-unset-field` | 1 | `update_mask`; an allowed, `OPTIONAL` resource field is unset | append the lowest-numbered such field | masked-but-absent field clears it | set |
| `mask-path-drop` | 1 | `update_mask` with a path whose field is set | remove the first such path | set-but-unmasked field is ignored | set |
| `mask-path-duplicate` | 1 | `update_mask` with at least one path | repeat the first path | duplicate path handling | set |
| `checksum-variants` | 1 | integer field `<x>_crc32c` with a sibling bytes field `<x>` (Google Cloud data-integrity convention) | CRC32C(`<x>`), CRC32C(`<x>`)+1 mod 2^32, `0`, `4294967296` | checksum verification and range | both |
| `iam-version` | 1 | `google.iam.v1` mixin: `Policy.version` or `GetPolicyOptions.requested_policy_version` | `0`, `1`, `2`, `3`, `4` | policy version validation | both |
| `iam-permission-variants` | 1 | `google.iam.v1.TestIamPermissionsRequest.permissions` | append `zz.unknown.permission`, `notdotted`, `*` | unknown and malformed permissions | both |
| `oneof-switch` | 2 | oneof with another allowed member; one member set | clear the set member and set the first other allowed member to its tier-2 variant 0 (message: `{}`) | oneof arm handling | set |
| `duration-edge` | 2 | `google.protobuf.Duration` | `0s`, `-1s`, `86400.5s`, `315576000000s` | duration range and precision | both |
| `timestamp-edge` | 2 | `google.protobuf.Timestamp` | `1970-01-01T00:00:00Z`, `0001-01-01T00:00:00Z`, `9999-12-31T23:59:59Z`, `2100-01-01T00:00:00.123456789Z` | past, extreme and nanosecond timestamps | both |
| `map-entry-add` | 2 | map field | add key `zz-key` with value `zz-value` (string) or `1` (integer) | map acceptance, response echo | both |
| `map-key-invalid` | 2 | map field | add key `""`, `Zz`, `zz.key`, `ä`, `k` + 63×`z` (64 chars) | key validation (case, charset, length) | both |
| `map-value-edge` | 2 | map field | string value `""`, 64×`z`, 16385×`z`; integer value `0`, `-1`, `9999` | value validation and size limit | both |
| `map-many-entries` | 2 | map field | replace with 65 entries `zz-k00`…`zz-k64`, values `v` | entry-count limit | both |
| `repeated-empty` | 2 | repeated field | set to `[]` | empty-list handling | set |
| `repeated-duplicate` | 2 | repeated field | append a copy of the first element | duplicate merging or rejection | set |
| `repeated-reverse` | 2 | repeated field with at least 2 elements | reverse the order | order sensitivity of the response | set |
| `repeated-element-empty` | 2 | repeated message field, not a well-known string type | append `{}` | validation of empty elements | both |
| `string-trailing-space` | 3 | string field | append one space | whitespace trimming | set |
| `string-non-ascii` | 3 | string field | append `é` (U+00E9) | non-ASCII handling | set |
| `string-long` | 3 | string field | pad with `z` to 256 and 16385 characters | length limits | set |
| `int-edge` | 3 | integer field | `0`, `-1`, `1`, type max, type min (64-bit values as JSON strings) | integer range validation | both |
| `bytes-edge` | 3 | bytes field | `""`, `AA==` (0x00), `/w==` (0xFF), 32768×`z` encoded | empty, binary and large payloads | both |
| `bool-flip` | 3 | bool field | negate (unset becomes `true`) | flag handling | both |
| `enum-edge` | 3 | enum field | `0`, highest declared number + 1 (numeric), up to 3 declared non-zero values not in the base, lowest first | unspecified and unknown enum values | both |

The catalogue has 41 operators. Each candidate is one operator, one site,
one path and one variant index.

## Rules for bases, sites and rewrites

1. Bases come from the training scenarios only. A neighbour of a holdout
   scenario would leak holdout inputs into training.
2. Only the site's request changes, apart from the rewrites in this list.
   Steps before and after the site stay. A later step that references a
   failed site's response is skipped and recorded as `unresolved`, which
   still shows the state after the mutation.
3. Replace every occurrence of `${RUN}-<base-slug>-` with
   `${RUN}-<new-slug>-` in all string values of `steps` and `cleanup`.
4. Mutate only the literal part of a value that contains `${...}`. A value
   that is entirely a response placeholder accepts only operators that
   append to it. For `child-id-literal` on such a value, rebuild the literal
   name when the parent was created in the same scenario; otherwise the
   operator does not apply.
5. When an operator changes the ID on a create-shaped site, rewrite the
   composed name in every later step and in the cleanup entry to the new
   name. A cleanup entry that references the site's response is replaced by
   the literal composed name, so cleanup does not depend on the site
   succeeding.
6. A candidate is dropped when any of these holds:
   - the mutated request, in canonical protojson, equals the base request
     (this includes clearing an unset field or zeroing an implicit scalar);
   - `corpus check` with the policy reports a violation for the scenario
     (field allowlist, resource pattern, condition, request type or
     placeholder resolution);
   - the scenario file exceeds 64 KiB;
   - its stable key or slug appears in the previous rounds' list.
7. Shape constraints the gate must enforce, stated in policy terms:
   - Resource-name operators touch the free tail only. Any change to the
     fixed prefix, the parent of a create-shaped site, or the project
     segment is denied by the resource patterns.
   - A field pinned by an equality condition takes no operator. A field
     bounded by a condition takes only values inside the bound.
   - Fields checked with `in` against a policy list keep their values. Only
     `repeated-empty`, `repeated-duplicate` and `repeated-reverse` apply
     to them, and only if the condition still holds afterwards.
   - A site creates at most one resource, and its composed name must still
     match the corpus prefix. Cleanup is the only removal guarantee: the
     recorder's prefix sweep covers some resource types only.
   - On a delete-shaped site, the original resource must still have its own
     cleanup entry, because a mutation can make the delete fail.
   - Positive Duration values under `86400s` and Timestamps between now and
     2100 are excluded. They can expire a resource during the scenario, so
     the two recording passes would differ.
   - Values relative to the current time are never used.

## Selection for a cap N

Inputs: training bases, the policy, the descriptors, N, the previous
rounds' keys, and the per-job call budgets.

1. **Enumerate** every candidate and compute its stable key
   `K = <base scenario name>|<site step id>|<path>|<operator id>|<variant index>`
   and `h = hex(SHA-256(K))`. The key never contains the generated slug.
2. **Gate** with the rules above.
3. **Deduplicate identical requests**: different operators can produce
   the same request (for example `field-clear`, `repeated-empty` and
   `bytes-edge` variant 0). Keep one candidate per
   `(base, site, canonical mutated request)`: lowest tier, then smallest
   `h`.
4. **Collapse similar bases** on `D = (rpc, path, operator id, variant
   index, RPC sequence of the steps before the site)`, keeping the smallest
   `h`. This is a heuristic: bases with the same preceding RPCs but
   different requests collapse, which saves budget at the cost of some
   coverage.
5. **Order RPCs** by full method name in byte order.
6. **Round-robin**: repeat rounds until N candidates are chosen or every
   queue is empty. In each round, for each RPC with candidates left, choose
   the candidate with the smallest tuple
   `(tier, uses of this operator in this RPC, uses of this operator overall,
   uses of this path in this RPC, variant index, h)`. The tier is the
   Tier column; `field-clear` takes 1 on `REQUIRED` fields and 3 otherwise.
7. **Budget**: a scenario's cost per policy category is its step and
   cleanup calls plus the recorder's sweep reserve (3 reads per list
   scope, and 1 write per create or upsert step). Skip a candidate whose cost would push the
   chosen set over the job budget left after the scenarios already
   recorded in the same job, less a 10% margin. The default budget is
   `record_job_calls` (1200 reads and 1200 writes per service); passes 1 and 2 each
   spend it.
8. **Output** the chosen candidates in selection order, together with
   their keys, so the next round can exclude them.

The same inputs always produce the same set. Expected policy denials are
zero; any denial in a recording run is a generator defect, because
`external.stop_after_denials` (40) ends the run.

## Naming

The slug is `m-<h[0:12]>-<operator id>-<base slug>`, cut to 60
characters, with trailing hyphens removed. It matches `[a-z0-9-]{3,60}`
because hex digits, operator IDs and base slugs use only those characters.
The `m-` prefix marks generated scenarios. The slug depends only on the
stable key and the base slug, so it never changes between rounds. A
collision of the 48-bit hash prefix with an existing or chosen slug stops
generation with an error instead of picking another slug. The scenario
`name` is `<service>/<slug>`. Step IDs, `rpc_under_test` and `cost` are
copied from the base. A 60-character slug keeps generated resource IDs
short, except under `create-id-length`, which sets the total on purpose.

## Considered and rejected

| Operator | Reason |
|----------|--------|
| Unknown field injection | protojson rejects it before sending, and the field allowlist denies it |
| Both oneof members set | protojson rejects a oneof set twice |
| Wrong JSON type, invalid base64, out-of-range Duration or Timestamp, int beyond type range | client-side parse error; no gRPC status, so no recording |
| FieldMask `*` or snake_case paths | Go protojson accepts only lowerCamelCase paths that are valid full names, so `*` and `a_b` fail to parse (`encoding/protojson`, `unmarshalFieldMask`) |
| Malformed or cross-project resource names | denied by resource patterns; a successful call could touch resources outside the run |
| Bytes values near a service's payload limit | a value whose base64 form approaches 64 KiB does not fit in a scenario file; `bytes-edge` stops at 32 KiB |
| Short TTL or near-future expiry | the resource vanishes during the scenario, and the passes differ |
| Roles or members outside the policy lists | denied by IAM conditions |
| Service-specific alias values (such as a `latest` keyword) | not derivable from descriptors; would need a per-service hint file |
| Adding, removing or reordering steps; parallel calls | outside the one-request scope; the recorder runs steps in order |
| Request metadata and headers | not part of the request message |

## Open questions

- The `fields` list could be an allowlist of exact paths or a prefix list.
  `secret` and `secret.replication` are both listed, which suggests exact
  paths. This document assumes exact paths plus `.*`.
- Whether `*` in a resource pattern matches `/`, `.`, `~` or the empty
  string decides which `create-id-charset` and `name-missing` variants pass.
  The gate settles this by running `corpus check`.
- Whether "Start secret names with `${RUN}-<slug>-`" means the scenario's
  own slug. Rule 3 assumes it does.
- `create-id-length` needs the length of the run ID that replaces
  `${RUN}`. Recordings show `r0`, which is the redacted form. The operator
  stays disabled until the length is documented.
- YAML forms of FieldMask, Duration and Timestamp: protojson writes a
  FieldMask as one comma-separated lowerCamelCase string, but the policy
  names `update_mask.paths`.
- Generated scenarios in `corpus/scenarios` would enter `corpus split`,
  which assigns holdout by name hash. This could move neighbours into
  holdout and change the split of existing files.
- Whether a denied step produces a recording line, and how it counts
  against `stop_after_denials`.

## Resolved

- Field list: exact paths plus `.*` subtrees (`internal/extpolicy/decide.go:251`, `internal/extpolicy/fields.go:24`).
- Pattern `*`: the capture must match `[A-Za-z0-9_-]+`, so `/`, `.`, `~` and the empty string are denied (`internal/extpolicy/decide.go:49`, `:230`).
- Run prefix: `corpus check` requires the scenario's own slug (`internal/scenario/check.go:108`), so rule 3 holds.
- `create-id-length` stays disabled: recordings redact the run ID to `r0` (`internal/recording/redact.go:23`); the gateway accepts 6 to 21 characters (`internal/extpolicy/decide.go:47`), which is not a documented length.
- FieldMask: scenarios write one comma-separated lowerCamelCase string, because requests pass through protojson (`internal/scenario/resolve.go:188`); the policy names the decoded field `update_mask.paths`.
- Split: generated scenarios go to training only and never through `corpus split` (docs/corpus.md, Mutation).
- Mutation bases with generated slugs are skipped in later rounds and still count toward the budget and slug collision checks.
- Denials: a refused step drops the scenario's recording (`cmd/recorder/record.go:218`, `:108`) and counts once against `stop_after_denials` (`internal/gateway/server.go:286`).
