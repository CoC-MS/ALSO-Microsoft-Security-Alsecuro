# Activity log gaps

The Activity log is a useful record of supported actions by this ALSecuro instance, not a complete audit trail.

## Who initiated a change

ALSecuro does not authenticate individual browser users, so the person who initiated an action is generally **Unknown**. The execution account is the Microsoft account available to carry out an action; it is not necessarily the person who initiated it. For some background jobs, the account is read when the result is recorded and may have changed since the job began.

Scheduled GDAP approvals and automatic fix-rule actions are labelled **Automatic / system**. Historical entries may lack an initiator, execution account, item details, or a run identifier. Missing historical information is not reconstructed.

## Results and incomplete actions

**Unknown** means the outcome cannot be established; it does not mean that the action failed or that nothing changed. An unknown count represents an attempt, not a confirmed number of changed items.

- A completed consent request does not establish whether the approval was new. It is recorded as unknown; a request interrupted before a response may not be recorded.
- If a job fails without reliable item results, its outcome may be unknown. Some prerequisite changes made during a delete can remain after an exception without an individually recorded result.
- An Azure run without a reliable result file is unknown, not automatically failed.
- Purview runs awaiting results are stored locally for recovery. After six hours without a result, observed changes are retained where available and the remainder is marked unknown.

Previews and supported no-op settings changes are not recorded as changes. When an outcome is **Failed**, check its details and related entries rather than assuming every preceding step was reversed.

## Actions not recorded

Some actions inside this instance are not recorded in the Changes view: sign-outs, customer discovery, UI preferences, golden snapshot files, and changes to report or backup data. The Information and Diagnostics views may contain related operational messages, but are not a substitute for complete change records.

Changes made in Microsoft portals, by other ALSecuro instances, or by directly editing configuration files are outside this instance's capture.

## Durability and verification

Most job entries are written after completion. A crash or restart before a callback or audit append can leave a completed or partial change unrecorded. Individual app and consent operations also have a window between the external action and the local record.

Purview recovery depends on the pending record being saved and its result file remaining available; a crash between queuing the run and saving the pending record can still lose it. Log-write failures or deletion of local data can also lose evidence.

The log's hash chain detects changes within the retained local history. Someone with full control of the computer can replace both the log and its head; export and keep an independent copy when needed. New supported runs retain at most ten sanitized item outcomes per customer, without item names or free text.
