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

The tick **Also switch on Task check**, in the dialog that switches AI review on, switches Task
check on with the same confirmation. It keeps the saved list of Jira projects. At the first
switch-on there is no list yet. No Jira task is read until an organisation admin saves a list with
**Change**.

- **Who may.** The permission `org.ai.manage`, held by an organisation admin.
- **Switch off.** The button **Switch off** needs no confirmation. It is there whenever Task check
  is on or paused, also while AI review is off. A running check stops: it makes no more model calls
  and stores no result.
- **Jira projects.** **Change** edits the list without switching anything.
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
   the task text. A requirement whose quote is not in the text is dropped.
2. **Trace.** A standard model reads the change with the same read-only tools as
   [AI review](./ai-review.md). For each requirement it names the code, at most 3 places of at most
   40 lines each, and at most 3 tests. It also names parts of the change that no requirement asks for.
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
- **Check again.** It runs the check alone for the newest analysis, with a fresh trace. It runs on
  a draft merge request and skips a closed one.

## What is sent to the provider

Whoever switches Task check on confirms this text, which the API returns too:

> Task check sends the title and description of the task linked to a merge request to `<host>`
> (`<models>`), with the code AI review already sends. Qualor reads the task from `<sources>` with
> `<organisation>`'s connections. It does not read comments or attachments. Secrets in the text are
> masked.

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
confirmed the notice, the provider's host and model, and the keys of the Jira projects
([Roles and the audit log](./roles-and-audit.md#what-is-recorded)).
