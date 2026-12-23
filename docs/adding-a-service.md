# Adding a recording service

1. Register the directory, protobuf service, API host and version, and resource
   lifecycle in [`internal/recordservice/service.go`](../internal/recordservice/service.go).
   Link the generated protobuf package there so policy validation, corpus tools,
   and replay can resolve its messages. Record the list scope and whether the
   service's filter can return resources outside the run prefix.
2. Add the service to [`policy/google-cloud-emulator.yaml`](../policy/google-cloud-emulator.yaml).
   Allow each method and request field explicitly. Scope resources to the
   recording project and run, add CEL conditions for fields that need value
   constraints, and list comparison fields whose values vary between passes.
   Give the service one `*-read` and one `*-write` category and define monthly,
   job, and record-job limits for both. The workflow reserves categories from
   the validated scenario set.
3. Define the create (and upsert, where applicable), list, and delete methods
   in the registry. Each scenario needs a cleanup delete for each created
   resource. Keep list parents derivable before executing the scenario so the
   recorder and mutator can budget the sweep. The recorder expects the list
   response to expose the registered collection and its items' `name` fields.
4. Add per-method audit mappings in [`cmd/gateway/reconcile.go`](../cmd/gateway/reconcile.go).
   Check which resource each method logs, whether it uses the project number,
   and whether Cloud Audit Logs can omit the call. The REST leftover scan
   supports project and location scopes. Enable the service's Data Access
   logs and grant the recording account the required list permissions.

Resource templates and audit mappings reflect each API. Mutation operators
use protobuf descriptors and produce candidates only for fields they support.
The acceptance client still exercises a fixed set of Secret Manager calls and
Cloud Tasks denials. See [Corpus](corpus.md) and [External-call stage](external.md).
