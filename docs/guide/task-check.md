Task check is not released yet. It ships in Qualor 0.19.

# Task check

Task check reads the task linked to a merge request and sends its title and description to the AI
provider, with the code [AI review](./ai-review.md) already sends. The task is a GitHub issue, a
GitLab issue, an Azure Boards work item or a Jira issue. Qualor uses it to show which of the task's
requirements the change implements and tests.

It is off by default. An organisation admin switches it on in **Settings → AI**.

## What it needs

- [AI review](./ai-review.md) is on for the organisation. Task check cannot be switched on without
  it. When AI review is switched off, Task check keeps its setting and stops. Its chip says
  **Paused**.
- The organisation's connection to the system the tasks live in: [GitHub](./github.md),
  [GitLab](./gitlab.md), [Azure DevOps](./azure-devops.md) or [Jira](./jira.md).
- The connection's permission to read tasks ([Where tasks come from](#where-tasks-come-from)).

## Switching it on

Task check is a section of **Settings → AI**, under AI review. Its chip says **Off**, **On** or
**Paused**.

1. Press **Switch on**. The button shows only while AI review is on.
2. The dialog **Switch on Task check** shows what is sent and where
   ([What is sent to the provider](#what-is-sent-to-the-provider)).
3. With Jira connected, the dialog lists the Jira projects to read tasks from. Tick them. Until a
   list is saved, the projects mapped to the organisation's Qualor projects are ticked at first.
4. Press **Switch on and send task text to** the provider's host.

The tick **Also switch on Task check**, in the dialog that switches AI review on for the first time,
switches Task check on with the same confirmation. It keeps a saved list of Jira projects. Without
one, no Jira task is read until an organisation admin saves a list with **Change**.

- **Who may.** The permission `org.ai.manage`, held by an organisation admin.
- **Switch off.** The button **Switch off** needs no confirmation. It is there whenever Task check
  is on or paused, also while AI review is off. A running check stops: it makes no more model calls
  and stores no result.
- **Jira projects.** **Change** edits the list without switching anything.
- **API.** `PUT /organizations/{id}/ai/review/task-check` does the same ([API](./webhooks-and-api.md)).
- **A new provider.** A confirmation covers one provider and its models. When an instance admin
  changes either, Task check pauses until an organisation admin presses **Confirm**. The tick
  **Keep Task check on** in AI review's confirmation does the same.

## Where tasks come from

| Source                  | A task is linked when                                                                                                      | Qualor reads                                    | Permission it needs                                                                          |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------- | -------------------------------------------------------------------------------------------- |
| GitHub issues           | a pull request closes the issue: "Closes #12" in its description, or the issue in its Development list                     | the first 10 issues it closes                   | the App's **Issues: Read-only** ([GitHub](./github.md#create-it))                            |
| GitLab issues           | a merge request closes the issue: "Closes #12" in its description                                                          | the first 20 issues it closes                   | the token's scope `api`, as the connection needs ([GitLab](./gitlab.md))                     |
| Azure Boards work items | a work item is linked to the pull request                                                                                  | the first 20 linked work items                  | the token's **Work Items: Read** ([Azure DevOps](./azure-devops.md#a-personal-access-token)) |
| Jira issues             | a key such as `PROJ-412` of a ticked Jira project is in the branch name, the title or the description of the merge request | the issues of the first 20 keys                 | the Jira account's right to browse the project ([Jira](./jira.md))                           |
| No task linked          | none                                                                                                                       | the merge request's description. Qualor says so | none                                                                                         |

- **Jira keys.** Qualor looks for the keys of the ticked projects, in any case. So `feature_proj-12`
  finds `PROJ-12`, and `UTF-8` and `CVE-2026-1234` find nothing.
- **Ticked projects.** Up to 100 Jira projects can be ticked.
- **GitLab and Jira.** A key in GitLab's own closing list counts too, when its Jira project is
  ticked.
- **Several sources.** One merge request can link tasks from its SCM and from Jira.
- **Not read.** Comments and attachments.

## Which tasks are read

Qualor reads a task only when it belongs to the same place as the merge request.

| Source       | Read only when                                                                                                                                    |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------- |
| GitHub       | the issue is in the pull request's own repository                                                                                                 |
| GitLab       | the issue is in the merge request's own project, is not confidential, and the project shows its issues to everyone who can see its merge requests |
| Azure DevOps | the work item is in the repository's own Azure DevOps project                                                                                     |
| Jira         | the issue is in a ticked Jira project, as Jira names the project of the issue, and the issue has no security level                                |

- **Outside the rules.** The task is named by its key, such as `acme/billing#7`. Its title and
  description arrive with the answer that says where the task belongs. Qualor never uses, stores,
  sends or shows them. A GitHub issue in a repository the App's token cannot see, such as another
  private repository, is left out without a name.
- **Restricted tasks.** A GitLab issue in a project whose issues are visible to fewer people than
  its merge requests, and a Jira issue with a security level, are named by their key and not read.
  Qualor also names a GitLab issue this way when it cannot read the project's settings.
- **At most 3 tasks.** The SCM's tasks come first, then the Jira keys. The others are named by their
  key and not read.
- **The text.** A title is cut at 255 characters and a description at 12 000.
- **Text forms.** GitHub and GitLab Markdown and Jira's wiki markup are read as written. Azure
  DevOps HTML becomes plain text. A work item's description comes first. Its **Acceptance
  criteria** and **Repro steps** follow, under the headings `Acceptance criteria:` and
  `Repro steps:`.

## How the check works

Qualor lists what the task asks for, finds the code and tests that answer each requirement, and
measures four facts about them. The AI only reads. Code decides what stays.

1. **Requirements.** A fast model lists the requirements of each task, each with a short quote from
   the task text. A requirement whose quote is not in the text is dropped. The first 20, over all
   tasks, are checked.
2. **Trace.** A standard model reads the change with the same read-only tools as
   [AI review](./ai-review.md). For each requirement it names the code, at most 3 places of at most
   40 lines each, and at most 3 tests. It also names up to 5 parts of the change that no requirement
   asks for.
3. **Verification.** Code measures what the model named ([What code checks](#what-code-checks)) and
   lowers any status the facts do not support. It never raises one.

### Statuses

| Shown as              | Meaning                                                    |
| --------------------- | ---------------------------------------------------------- |
| Tested                | implemented, and a named test proves it                    |
| Done, no test         | implemented, and no test proves it                         |
| Partly done           | part of it is implemented. The reason says what is missing |
| Not found             | nothing in the change implements it                        |
| Can't check from code | code cannot decide it, such as a speed target or an approval |

A row is **open** when it is Done, no test, Partly done or Not found.

### What code checks

| Fact                               | How it is measured                                                                                                                       | When it fails                                                                         |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------- |
| The cited code exists              | The path is a file of the merge request's snapshot, not on a path excluded from AI, and the lines are inside it                          | The citation is dropped. With no code left, the row becomes Not found                 |
| The cited code is in this change   | A cited line is among the merge request's changed lines                                                                                  | The row is flagged. Code written before the merge request is allowed                  |
| The named test exists              | The path is a test file ([`tests.include` and `tests.exclude`](./configuration.md)) with a test of that name                             | The test is dropped. A Tested row becomes Done, no test                               |
| The cited lines are covered        | The coverage report the analysis uploaded, read for the cited lines                                                                      | A Tested row whose lines are uncovered or partly covered becomes Done, no test, and lists the lines |

- **A test of that name.** The name is the whole text of a string in the test file, such as
  `it('returns 404 when the cart is missing')`, or a test function or method the file declares,
  such as `def test_returns_404` or `TEST(Cart, Returns404)`. Case counts, and a run of spaces
  counts as one. A name under 4 characters, or a word of the test frameworks such as `test` or
  `expect`, never counts.
- **Coverage counts only for the analysis's own scan of the same file.** When the scanned file is not
  the file of the merge request's head commit, or the report belongs to another analysis, coverage is
  unknown. A Tested row stays Tested and says so.
- **Qualor reads no test results.** Coverage shows that the test run executed the lines. It does not
  show that the named test did, or that it passed.
- **No coverage of the cited code.** Without a coverage report, or when the report measures none
  of the cited places, a Tested row says that Qualor checked that the tests exist, not that they
  run this code.

### Budget and models

- **Budget.** A check uses up to 20 % of **Tokens per review**. The reviewers keep the rest. A check
  that makes no model call takes nothing from them. The requirements get a quarter of the
  allowance and the trace the rest.
- **Small reviews.** With **Tokens per review** below 20 480, its 20 % is less than one answer of
  the model. Every check is then skipped, even with the day's budget left.
- **Day's budgets.** The check counts in the same daily budgets as AI review
  ([Budgets and today's usage](./ai-review.md#budgets-and-todays-usage)). It is skipped while the
  day's budget is spent.
- **Models.** The requirements run on the provider's fast model and the trace on its standard model.
  Where no fast model is set, both run on the standard model ([Model tiers](./ai-assistant.md#model-tiers)).

### Between pushes

- **Reuse.** A push that changes neither a task's text, nor the diff, nor a file the last check
  cites reuses that check's requirements and trace, and calls no model. Code checks the reused rows
  again on the new push ([What code checks](#what-code-checks)). A changed task text lists its
  requirements again.
- **Check again.** It redoes the check of the newest analysis: it reads the task, lists the
  requirements and traces them again. It keeps the requirements of an unchanged task that an earlier
  done check listed. It runs on a draft merge request and skips a closed one
  ([Check again](#check-again)).

## Where the result shows

Task check never counts in the quality gate.

### In the merge request's comment

Qualor's summary comment gets a section **Task check**, after **Tests in this change**
([Test protection](./test-protection.md#where-it-shows)). A finished check shows:

- the task, with its title, or the note that the description was checked instead;
- the counts, such as `Requirements: 3 tested · 1 done without a test · 1 not found`;
- the open rows, each with its status, the requirement and its first cited place;
- the tested rows in a folded list, the files outside the task, a link to Qualor and the checked
  commit;
- `Not read:` and the keys of the linked tasks Qualor could not read, each with the reason, such as
  `PROJ-9 (no access)`. It lists 5, then says `and N more`;
- when the task lists more than 20 requirements, the note `The task lists more requirements; Qualor
  checked the first 20.`

A check that has not finished, or did not run, shows one sentence instead.

The section holds at most 3 KiB. In a full comment it drops the tested rows first, then the files
outside the task, then open rows from the end. The counts and the link stay.

The comment ends with a folded **Prompt for an AI agent**, to paste into a coding agent. It lists
the open rows of the newest check, then the open findings of
[AI review](./ai-review.md#the-summary), but only when that review finished on the newest commit. A
review that did not run again on a push adds none. It holds at most 4 KiB, and it is the first part
dropped when the comment is full.

### On the merge request page

The merge request's overview in Qualor shows the card **Task check** in the place of the panel
**Tests in this change**, and shows that panel at its foot. The card shows once the merge request
has an analysis.

| State | When | The card says |
|---|---|---|
| Running | the check waits or runs | "Qualor is reading the task and the change. It usually takes a minute or two. The quality gate does not wait for it." |
| Done | the check finished | how many requirements are tested and what is left, then one row per requirement |
| Nothing to check | no task and no description are linked, or the task names nothing checkable | "No task is linked to this merge request, and it has no description." and how to link one, or "The task `PROJ-7` names nothing Qualor can check in code." |
| Task not read | no linked task could be read | why, with the task's key. For a Jira task, or a GitHub App without the **Issues** permission, also a link to where to fix it |
| Skipped | the merge request is a draft, the day's budget is spent, **Tokens per review** is too small, or no usable code came with the analysis | one sentence, such as "This merge request is a draft. Task check runs when it is marked ready." |
| Not finished | the check failed | the reason, then "Task check runs again with the next push." |
| Off | Task check is off. Organisation admins see this | what Task check does, and **Switch on in Settings → AI** |
| Paused | the AI provider or its models changed since Task check was switched on ([A new provider](#switching-it-on)). Organisation admins see this | "Task check is paused: the AI provider or its models changed since it was switched on." and **Confirm in Settings → AI** |
| Not run | the analysis is older than Task check, or a newer analysis replaced its check | "Task check did not run for this analysis." |

- **No card.** For everyone but an organisation admin, an off or paused Task check shows only the
  panel. So does a check that stopped because Task check was switched off or paused, and one
  skipped because the merge request is closed.
- **A done card.** Its head says **AI-generated, may be wrong**. A row has the requirement's number,
  its text, the status, the code, the test and what Qualor measured. **Details** opens the quote
  from the task, the cited code with the uncovered lines marked, the test and the reason. Below the
  rows come **Outside the task** and a note.
- **Running.** The card reads the check again every 5 seconds until it is done. After 120 reads, or
  4 failed reads in a row, it stops and says to reload the page.

### Check again

**Check again** clears the result of the newest analysis of a merge request and makes it again
([Between pushes](#between-pushes)). It shows in every state but Running, to Maintainers and above
(`ai.use`), while Task check is on.

- **What it redoes.** It reads the task and traces the requirements again. It lists them again,
  unless an earlier done check of the merge request listed the same task text. Then it keeps that
  listing.
- **The numbers.** A requirement keeps its number (`r1`) when it is reused. A requirement listed
  again keeps the number of an earlier one with the same quote from the task, whitespace ignored.
  Any other requirement gets the next free number.
- **The wording.** A requirement that is listed again can be worded differently.
- **The limit.** At most 6 an hour per merge request. After that, the card says when to try again.
- **No stored code.** When the server no longer holds the merge request's code, the press fails.
  Push again.

### For agents

The read-only MCP tool `qualor_task_check` answers for a merge request. It takes the `project`
key, the `mergeRequest` number and, optionally, the pushed `commit`. Without `commit`, it reads the
merge request's last successful analysis, so pass the pushed commit. It lists every open row with
its code and what Qualor measured, and counts the tested rows and the rows that cannot be checked
from code. It also says how many test protection issues are open, which only a person decides on.

When the check ran against the description, its first line says so and counts statements:
`Task check of #9 at f9d1ce12, against the pull request's description (no task linked): 2 statements, 2 tested.`
Its `checkedAgainst` is `description`. On GitLab the line says "merge request".

| `status` | Means |
|---|---|
| `pending` | CI has not analysed the commit yet, or the check is still running. Ask again in a minute |
| `done` | the check finished: read the open rows |
| `no_task` | no task is linked and the description is empty, or the task names nothing Qualor can check in code |
| `skipped` | the check did not run. The `reason` says why |
| `failed` | the check did not finish, or the analysis of the commit failed (`analysis_failed`) |
| `off` | Task check is off for the project |

The call goes into [the agent's loop](./mcp.md#the-agents-loop): after `qualor_gate_status`, the
agent calls `qualor_task_check` with the same commit. It implements what is not found, adds the
missing tests and pushes again, until no row is open.

The REST paths are the same ones the card uses:

| Path | Does | Needs |
|---|---|---|
| `GET /api/v0/analyses/{id}/task-check` | reads the check of one analysis. While it runs, the answer has `Retry-After: 5` | read access |
| `POST /api/v0/branches/{id}/task-check` | **Check again**: 202 with the answer | `ai.use` and a Write token |

The POST answers 409 with `TASK_CHECK_RUNNING`, `TASK_CHECK_NO_SNAPSHOT` (push again),
`TASK_CHECK_OFF` or `NOT_A_MERGE_REQUEST`. After 6 presses in an hour it answers 429 with
`Retry-After`.

## What is sent to the provider

Whoever switches Task check on confirms this text, which the API returns too:

> Task check sends the title and description of the task linked to a merge request to `<host>`
> (`<models>`), with the code AI review already sends. Qualor reads the task from `<sources>` with
> `<organisation>`'s connections. It does not read comments or attachments. Text that looks like a
> key, token or password is masked.

Masking recognises keys and tokens in known formats, and values of 8 characters or more after a
label such as `password:` that mix letters with digits or symbols. A plain word used as a password,
or a secret written as plain prose, may not be recognised, so do not put secrets in tasks.

- `<host>` and `<models>` are the provider's address and its models, as in
  [AI review's warning](./ai-review.md#the-warning).
- `<sources>` names the connected sources: GitHub, GitLab, Azure DevOps and Jira.
- Every text is masked for secrets before it leaves Qualor. A text that cannot be masked stops the
  check. It is never sent as it is.

## Who sees the task

The task's title and the requirements Qualor lists from it are shown in the merge request's comment
and in Qualor, to everyone who can read them there.

Qualor checks the task's own visibility where the provider says it cheaply: a GitLab project's issue
access and a Jira issue's security level. It does not check Azure DevOps area paths. A work item
that an area path hides from some people, in the repository's own project, is read. Its title is
shown to everyone who can read the comment.

## The audit log

With the audit log (`audit-log`), each change of these settings is recorded as
`organization.task_check_changed`. Its details are whether Task check is on, whether this change
confirmed the notice, the provider's host and model, and the keys of the Jira projects. A press of
**Check again** that starts a check is recorded as `ai.task_check_requested`, with the check and
the analysis ([Roles and the audit log](./roles-and-audit.md#what-is-recorded)).
