# Forgejo

Connect Qualor to a [Forgejo](https://forgejo.org) server and it reports on every pull request
there: a commit status with the quality gate's verdict, one summary comment, and comments on the
changed lines. The scan itself runs in Forgejo Actions.

This is the first part of the Forgejo connector. It decorates pull requests. It does not yet set up
CI for you, open fix pull requests, answer replies or read Forgejo issues for
[Task check](./task-check.md); [What is not there yet](#what-is-not-there-yet) lists them.

## What Qualor writes

For each analysis of a branch of a mapped repository:

- **A commit status** named `qualor/<project key>` on the analysed commit, with the gate's verdict
  and a link to the branch in Qualor. Forgejo keeps a row for every status posted, so Qualor reads
  the newest one first and posts only when the verdict, its text or its link changed.
- **A summary comment** on the pull request, found by its hidden marker and edited in place. It
  holds the verdict, the new issues and, once the checkout is right, how many are commented on the
  lines.
- **A review** of kind _Comment_ with one comment on each changed line that has a new issue, up to
  a bound per pull request. Qualor writes them only when the analysed commit is the pull request's
  head and the workflow checked that head out. Comments of people and of other bots are never
  touched, and a thread is never deleted or edited once its review is submitted. Forgejo writes a
  review comment by comment before it submits it, so an interrupted analysis can leave a review that
  was never submitted: the next analysis of the same project that could comment on the lines deletes
  it, with its comments, even when it has nothing to write. Qualor deletes no other unsubmitted
  review: only one of its own account that holds nothing but its comments about that project's
  issues. Projects that share a repository decorate a pull request one at a time (within one Qualor
  server process).
- **A note when an issue leaves the analysis or comes back.** Forgejo has no way to resolve a
  conversation through its API, so Qualor adds a comment under the thread's own line, once for each
  fix: the issue is no longer open in the analysis of `abc1234`. Where a person replied in the
  thread, the note says the issue was fixed in `abc1234` and that Qualor leaves the thread open for
  them. An issue marked as a false positive, won't fix or resolved in Qualor gets the first note,
  unless a person replied in its thread, and an issue that is open again gets a note saying so.
  Qualor writes at most 20 notes in one analysis, and none of the first two kinds when the pull
  request has too many reviews of other people for it to tell who replied. A thread made on an earlier
  commit gets its note on that commit, so the note stays with the thread even when a later commit
  changed or removed the line. A person resolves the conversation.

When the pull request is not open, Qualor sets the commit status and writes nothing else. When the
analysed commit is no longer the pull request's head, or the workflow checked out another commit
(Forgejo's merge commit, by default), the summary says why there are no line comments.

## Before you start

- A Forgejo server your Qualor server can reach. The address of its web site is the base URL, such
  as `https://git.example.org`, not its API root. A server on a private address must be listed in
  `QUALOR_SCM_INTERNAL_HOSTS` ([Configuration](./configuration.md)).
- A Forgejo account for Qualor, with write access to each repository: a collaborator or a member of
  a team with the _Write_ right. Use an account that only Qualor uses: Forgejo would publish a review
  that a person started with the account and never submitted together with the one Qualor writes, so
  Qualor writes no line comment while there is one.
- A personal access token of that account, under **Settings → Applications**, with the scopes
  `write:repository`, `write:issue` and `read:user`. Qualor stores it encrypted and never shows it
  again.
- The repository's Forgejo Actions turned on, and a runner that can run the scanner image.

## Connect Forgejo to Qualor

Under **Settings → Forgejo** (organization admins), choose **New connection**, type the address of
your Forgejo and the access token, and use **Test** to check them. Qualor never shows the token
again; to replace it, or to change the address (which needs the token again), open **Replace the
token or change the address** on the connection.

Then, under **Settings → Repositories**, choose the connection for each project and type the
repository as `owner/repo`.

The same is available through the API, with an organization admin's token:

```sh
curl -sS -X POST "$QUALOR_URL/api/v0/scm-connections" \
  -H "Authorization: Bearer $QUALOR_ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"organizationId": "<organisation id>", "provider": "forgejo",
       "baseUrl": "https://git.example.org", "token": "<the Forgejo token>"}'
```

`appId`, `privateKey`, `webhookSecret`, `ciSetupAllowed` and `fixMrsAllowed` are not fields of a
Forgejo connection yet, and sending one is a 422. The webhook secret comes with the webhook, in the
next part.

Check the connection with `POST /api/v0/scm-connections/{id}/test`, with or without
`"projectRef": "owner/repo"`. With a repository it also checks that the token's account may write to
it. To change the token, `PATCH /api/v0/scm-connections/{id}`; moving the base URL needs the token
again in the same request.

## Run the scanner in Forgejo Actions

The scanner recognises Forgejo Actions by `FORGEJO_ACTIONS=true`, which it checks before GitHub
Actions (Forgejo sets the `GITHUB_*` variables too). It reads the pull request from the event
payload, as it does on GitHub. Check out the **pull request's head** with the full history:

```yaml
name: Qualor
on:
  push:
    branches: [main]
  pull_request:
jobs:
  qualor:
    runs-on: docker
    container:
      image: qualor/scanner:0.20
    steps:
      - uses: actions/checkout@v5
        with:
          fetch-depth: 0
          ref: ${{ github.event.pull_request.head.sha || github.sha }}
      - run: qualor scan --project-key acme/payments
        env:
          QUALOR_URL: ${{ vars.QUALOR_URL }}
          QUALOR_TOKEN: ${{ secrets.QUALOR_TOKEN }}
```

Set `QUALOR_URL` as a variable and `QUALOR_TOKEN` as a secret of the repository, with a project
token from Qualor. The scanner reports the run's id and whether the checkout is the pull request's
head (`scm.forgejo` in the report). Without the `ref` line Forgejo checks out its merge commit, and
Qualor then comments on no line. See [Other CI systems](./other-ci.md) for what every job needs.

## What is not there yet

- Qualor does not set up CI in a repository, or add repositories, for Forgejo. Write the workflow
  above.
- No fix pull requests, and no automatic fix suggestions posted to a pull request.
- No webhook, and so no webhook secret: replies to Qualor's comments and review commands are not
  read. The secret comes with the webhook, in the next part.
- [Task check](./task-check.md) reads no Forgejo issues.

## Troubleshooting

| Symptom                                         | Likely cause                                                                                                                                                                                                                                                                                        |
| ----------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| The test says the token was refused             | The token is wrong, revoked or from another account.                                                                                                                                                                                                                                                |
| The test says a permission is missing           | The account has no write access to the repository, or the token lacks a scope above.                                                                                                                                                                                                                |
| The base URL is refused                         | It ends in `/api/v1`: give the web address. A private host must be in `QUALOR_SCM_INTERNAL_HOSTS`.                                                                                                                                                                                                  |
| No comments on the lines, the summary says why  | The checkout is not the pull request's head: add the `ref` line to the checkout step.                                                                                                                                                                                                               |
| The summary speaks of a review never submitted  | A person started a review with Qualor's account: submit it or delete it in Forgejo. Or an interrupted analysis of another project of the repository left it: that project's next analysis deletes it. Either way, the line comments come with the next analysis, not as soon as the review is gone. |
| The status is there, the summary comment is not | The pull request is closed or merged, or writing the comment failed (the token may lack the `write:issue` scope): see the server's log.                                                                                                                                                             |
| A comment is missing for an issue               | The issue's line is not an added line of the pull request, or the pull request has many issues.                                                                                                                                                                                                     |
