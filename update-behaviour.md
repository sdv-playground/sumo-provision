# How an update is supposed to work

This document states the behaviour of an update from release to verdict: what
each part decides, what it never decides, and what a unit must show at every
point. It is the reference to check code and tests against. Where the code
does something else today, section 10 says so.

`architecture.md` describes the parts. This document describes what they do
together.

Words used here:

- **Unit** — the device being updated. It runs one SOVD server for its
  **node**; the things that can be updated are the node's **components**.
- **Release** — a named set of component contents for one kind of unit.
- **Label** — the release name a component is published under.
- **Campaign** — one run that brings a unit from what it has to what the
  release says.
- **Trial** — the time between activating an update and its verdict.
- **Verdict** — commit or rollback.

## 1. The rules

1. **The unit is the source of truth.** Every run reads what the unit has. No
   part keeps a record of what a unit "should" have installed.
2. **Content is identified by digest, never by name.** Two builds with the same
   digests are the same content, whatever they are called.
3. **A label is opaque.** It is stored, signed and shown exactly as given. No
   part parses it, orders it or derives anything from it.
4. **A unit answers what it has in readable form.** Each component shows the
   label of the release it was installed from. That answer survives a restart,
   a power loss and a rollback, and it always belongs to the content actually
   in effect.
5. **Only an orchestrated update changes a unit.** There is no update outside
   a campaign.
6. **A trial has no timeout and no restart limit.** It ends only by a verdict.
   A unit in trial stays in trial across restarts and power loss.
7. **The verdict belongs to the node.** One commit or one rollback settles
   every update of the open trial. There is no partial commit.
8. **The unit decides what an update owes.** Whether an update needs a
   restart, and of what, is stated by the unit for that update. The
   orchestrator obeys; it does not guess.
9. **In one campaign the most demanding restart need wins.** If any member
   needs a node restart, the node restarts once. If no member needs a restart,
   nothing restarts.
10. **The orchestrator stays thin.** It converges one unit to one release. It
    does not decide which releases fit together or in which order a fleet is
    updated. A real offboard system owns that.

## 2. Release and target

A component release is the content of one component (its parts, each by
digest) under a label. A vehicle release is a set of component releases. A
channel target points one kind of unit, on one channel, at a vehicle release.

Publishing is idempotent and content-identified: publishing the same content
again yields the same release. The label is the only thing that can differ
between two releases with the same content.

Tower 2 signs. It signs one manifest per component (carrying the label and the
part digests) and one campaign per unit. Tower 2 keeps no state per unit.

## 3. Drift: what a campaign has to do

The orchestrator reads the unit's tree over SOVD: per component the installed
part digests, the label the unit shows, the update mode and the admin state.
It sends that tree with its request. Tower 2 compares it with the target and
answers with a signed campaign that carries only what differs, or with
"nothing to do".

Per component there are four outcomes:

| Unit has | Target says | Work |
|---|---|---|
| Same digests, same label | — | None. |
| Different digests | New content | **Content update**: manifest and the parts the unit lacks. |
| Same digests, another label | New name | **Rename**: manifest only. Sent only to a component that states it takes a rename in place. |
| Component present | Disabled or absent | **Disable**: a manifest with no parts. |

A component the unit does not advertise yet is deferred, not failed. A later
run picks it up once the unit serves it.

A component the unit advertises but cannot answer for right now (HTTP 503 on
one of its reads) is unknown, not empty. It does not hide the other
components, and it matters only when the target names it: then there is no
campaign for it until the unit answers.

A rename is an update of its own. It goes through the same steps as any other
update, including trial and verdict.

## 4. Steps of a campaign

A unit states an update mode per component:

- **Banked** — the update is written beside what runs, activated, and can be
  rolled back.
- **Singleshot** — the update is written in place and cannot be rolled back.

The two are never mixed in one step. The order is:

1. Each singleshot component alone, one step each. Its restart must never
   interrupt a banked trial.
2. All banked components together in one step.

Each step runs the same phases, in this order:

| Phase | What happens | If it fails |
|---|---|---|
| Guard | The step does not mix modes. A unit with an open trial gets no campaign (section 7). | The campaign does not start. |
| Transfer | For every member: register the update, upload the manifest and the parts, prepare. | Every registered update of the step is deleted. Nothing was activated. |
| Execute | For every member: activate. A banked member then pauses and waits for its verdict. | The members already executed are rolled back. |
| Restart | Each member gets what it owes (section 5). | The step is unhealthy. |
| Health | Every member is activated. | Rollback of the step; the campaign stops. |
| Verdict | One commit for the node. | — |

Transfer is complete for every member before any member is executed. A unit
is never left with some members activated and others not yet uploaded.

A first install of a unit puts everything it needs into one campaign.

## 5. Restart needs

After execute, the unit's update status states what that update owes:

- **node** — the node restarts.
- **component** — the component restarts on its own.
- **none** — the update is already in effect; nothing restarts.

The value is the one for the staged update, read after activation. A component
may declare "node" in general and still report "none" for one update, for
example a rename.

For the banked step the orchestrator applies rule 9:

- Any member owes a restart, of the node or of itself → one node restart for
  the step. The banked members activate together, so a member's own restart
  is folded into the node's.
- No member owes anything → no restart at all.
- A status that cannot be read counts as "node". A needless restart is
  bounded; a skipped one is not.

After a restart, each restarted member must be seen activated under a new boot
of the node. A member that owed nothing is taken as activated as it stands.

Activating a new key store is always a node restart. A node never re-binds
its own server in place.

## 6. Trial

From execute until the verdict the node is in trial.

- The unit runs the new content and shows the new labels.
- The unit refuses a new update.
- The trial survives restarts and power loss, with the same members and the
  same labels.
- Nothing ends it except a verdict (rule 6).

The orchestrator normally gives the verdict itself at the end of the step. It
can be told not to, which leaves the trial open for an operator to look at the
unit and decide.

## 7. Verdict

**Commit** makes every member of the trial permanent.

**Rollback** returns every member to what it had before: the previous content
and the previous label.

Both are node-level and settle the whole trial (rule 7). After a commit the
unit is idle and accepts a new campaign.

A rollback of content owes the node a restart. Until the node has restarted,
its update state reads `RebootPending` with restart reason `rollback`, and a
new campaign is refused. After that restart the unit is idle and accepts a new
campaign. A rollback of renames alone owes nothing: the unit is idle at once.

A run that finds a unit already in trial, or owing a restart, does not start a
campaign. The trial has to be settled first, by commit or rollback, and an
owed restart taken.

A unit can end a trial itself: its boot stage rolls back content that does not
start. The unit then states what it holds again, and is idle. A run that has
installed a component and finds the unit no longer holding it does not install
it again: it stops with a failure naming the component.

## 8. Rename

A rename is the case "same content, new label". It exists so that a unit
always shows the name of the release it is on, also when a new release did
not change a component.

- It is sent only to a component that states it takes a rename in place.
- Only the manifest is uploaded. No part is transferred or copied.
- The unit stores the new manifest beside the installed one, in the bank that
  is running. The other bank and the boot selection are not touched.
- It owes no restart (section 5).
- It is in trial until the node verdict, like every other member. During the
  trial the unit shows the new label.
- Commit makes the new manifest the installed one. Rollback removes it; the
  unit shows the old label again.
- In a campaign with content updates, the renamed members ride along: the node
  restarts once for the others, and the one verdict settles all.

A component that does not take a rename in place keeps its label until its
content changes. Its label is then display only and never a reason to update.

## 9. What a unit must show

These are the witnesses a test or a report reads. Each one is a read; none
changes the unit.

| Question | Where the unit answers |
|---|---|
| What content is installed? | The installed manifest of each component: part names and digests. |
| Under which name? | The same manifest's version: the label, verbatim. |
| How does this component update? | Its update mode: banked or singleshot, what it restarts in general, whether it takes a rename in place. |
| What does this update owe? | The update status, after activation. |
| Is a trial open, and for whom? | The node's update state: phase and members. |
| Why does the node owe a restart? | The same state's restart reason, while the phase is `RebootPending`: `activation` or `rollback`. |
| Did the node restart? | The node's boot id. |
| Which unit is this? | The node document's `x-identification`: its roster id, verbatim. |
| Is it provisioned? | The unit's own statement: the `hsm` member's `keys` item, `data.provisioned`. |
| Which target does it update to? | The node's `x-ota-update-target`: device and architecture, verbatim. |

A campaign is proven on a unit by these reads before, during and after it,
never by the tool's own "done".

## 10. Known differences today

- **The legacy tree has a verdict per component.** Rule 7 holds on `/v1`. On
  the legacy tree `rig commit` and `rig rollback` settle one component; the
  node-level verbs there are `commit-trials` and `rollback-trials`.
- **Rollback of a content trial restarts the node on `/v1` only.** After a
  rollback the unit reports the previous bank as active at once, but keeps
  running the trial content until its next restart. On `/v1` it says so: its
  update state reads `RebootPending` with restart reason `rollback`, and the
  orchestrator restarts the node right away unless told to leave it
  (`unit rollback --no-restart`, then `unit restart`). The legacy tree states
  no such restart and gets none.
- **No campaign-level test in this repository.** The step lifecycle is tested
  in the flash engine's repository, with a simulated unit. Nothing here runs
  towers, orchestrator and a unit together.
- **A component with one bank has no rename.** It keeps the label of the
  release its content came from.
- **A label longer than a unit can show never compares equal.** Such a
  component is asked to rename on every run.
