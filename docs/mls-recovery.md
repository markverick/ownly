# Workspace checkpoints

An enrolled workspace can restore its current documents and complete MLS state
without fetching missing application publications or old MLS commits. The owner
and other current peers need not be online. The returning device retains its own
MLS signing key and recovery private key.

## Enrollment

A workspace pins a recovery coordinator's HTTPS URL and P-256 public signing key
in its MLS group context. Its registration ID binds the MLS group ID to the
founder's signing key. Copying a group ID or claiming the owner's account name
cannot register a replacement group under that ID.

Enrollment requires the initial owner's device signature. Later requests prove
possession of an admitted device's MLS signing key. Existing NDN workspace
invitations and certificate validation still establish the owner's identity;
the coordinator does not replace that enrollment or issue workspace certificates.
Existing NDN credential validity and renewal policies still apply.

The coordinator is trusted to enforce membership authorization and order MLS
transitions. Owner-account devices may administer membership. Another admitted
device may resynchronize only itself, retaining its identity and signing key.
Removed devices cannot retrieve the current checkpoint or resynchronize.

Recovery uses additional MLS extensions and public handshake messages. Clients
must support their required capabilities. Existing workspaces retain their
existing enrollment; installing this version does not invent recovery authority
for an old group. An owner can explicitly reset a legacy group and enroll the
replacement after clients have upgraded. This cannot retroactively restore a
checkpoint that was never saved.

## Ordering and recovery

SQLite atomically compares each proposal's predecessor with the accepted state.
Exactly one competing successor is accepted. Clients build candidates in isolated
OpenMLS storage and persist them before submission. An uncertain acknowledgement
is resolved using the durable operation receipt. Accepted commits and Welcomes
remain in the local delivery journal until publication succeeds. A retry never
rolls a newer local group back to an older accepted candidate.

External resynchronization restores native MLS state; an exporter key is not a
substitute. The coordinator verifies the public commit and its resulting
GroupInfo, ratchet tree, confirmation tag, device identity, and signing key.
A public-state snapshot preserves already validated admissions across restart;
expiration of an old admission KeyPackage does not revoke that device. New
admissions still undergo OpenMLS KeyPackage validation.

Membership publications carry the coordinator's signed receipt. Healthy peers
can verify and apply them without contacting the coordinator. Ordinary edits
continue over SVS during another device's recovery or a coordinator outage.
Membership changes and checkpoint acknowledgements require the coordinator.

## Documents and storage

Each signed MLS leaf contains a separate HPKE recovery public key. A checkpoint
uses a fresh AES-GCM key wrapped for every currently admitted device. The service
retains public MLS state, encrypted Yjs document checkpoints, and signed operation
receipts. It receives neither document keys nor MLS epoch secrets. Old document
ciphertexts are replaced; operation receipts do not archive their contents.

A returning device opens its capsule using its retained recovery private key.
Successful external resynchronization rotates that key and atomically replaces
the checkpoint with capsules for the accepted membership. The persisted candidate
keeps the new key available if the process crashes before adoption.

Writers merge the previous accepted Yjs checkpoint with local documents before
compare-and-swap. A conflicting writer retries against the new state. Unchanged
state is not uploaded again; conditional signed reads omit unchanged ciphertext.
Root documents and persisted project documents participate in checkpointing.
Referenced binary blobs retain their existing repository storage path.

Checkpoints run in the background every 15 seconds. Local edits and SVS delivery
do not wait for them. A local edit is not a durable checkpoint acknowledgement;
an outage or a process exit before the next accepted checkpoint can leave only
older saved state. Retained recovery keys deliberately permit snapshot recovery;
these backups do not provide MLS history's forward secrecy while those keys exist.

Back up the coordinator signing-key configuration and SQLite database using
SQLite's online backup facility. Copying only the database file while WAL mode
is active is insufficient.

## Running the coordinator

Use Node.js 24 or later. Build the headless utility, initialize its signing key,
and place the service behind HTTPS:

```sh
npm run build:headless
node dist/recovery.js init recovery.json https://recovery.example.org
OWNLY_RECOVERY_ORIGINS=https://dev.ownly.work \
  node dist/recovery.js serve recovery.json recovery.sqlite
```

`init` creates a private configuration file without overwriting an existing one
and prints the public authority value. Set `VITE_OWNLY_RECOVERY_AUTHORITY` to that
value when building Ownly. Newly bootstrapped groups pin it and enroll before
publishing encrypted state. HTTPS is required except on loopback for local tests.

The listener defaults to `127.0.0.1:8081`. `OWNLY_RECOVERY_HOST` and
`OWNLY_RECOVERY_PORT` change its binding. Set `OWNLY_RECOVERY_ORIGINS` to a
comma-separated list of permitted browser origins. The default request limit is
64 MiB; `OWNLY_RECOVERY_MAX_BYTES` changes it.
