# Test protection

Test protection fails a merge request that weakens its own checks. When a change switches off a
test, adds a suppression or narrows the analysis, the scanner reports an issue. "Qualor way" fails
on it until a person accepts it in Qualor. A coding agent cannot accept it through MCP.

There is nothing to set up. The scanner compares each merge request with its merge base
([When it runs](#when-it-runs)). [Switching a rule off](#switching-a-rule-off) shows the one
switch there is.

## What it reports

The engine is `guard`, shown as **Test protection**. Its three rules all have the severity
**medium** and the quality **maintainability**.

| Rule | Name | Reports | Example message |
|---|---|---|---|
| `guard:test-skipped` | Tests switched off | a test that ran at the merge base is now switched off by a skip marker or a skip call | This change switches off the test “exports a large report” (`it.skip`). |
| `guard:suppression-added` | Suppressions added | a comment, annotation, attribute or marker that hides findings or takes lines out of coverage is added, moved, or kept on an edited line | This change adds a comment that hides findings: `eslint-disable-next-line no-console`. |
| `guard:analysis-config-changed` | Analysis narrowed or its configuration edited | the change makes the analysis see less, or edits a configuration file an analyzer of this scan loads | This change narrows the analysis: `qualor.yml` now excludes `src/legacy/**`. |

- **One issue per file per rule.** The message names the first three tests, markers or statements
  and counts the rest: “A”, “B”, “C” and 2 more.
- **Where it points.** At the line in question, when the report lists the file. A deleted file has
  no location, nor has a file outside the scan, such as the dotfiles `.gitignore` and
  `.trivyignore`. Then the message names the file: "This change narrows the analysis:
  `.trivyignore` now ignores `CVE-2026-1234`."
- **No code.** These issues carry no code snippet, so the issue page shows no code.
- **No secrets.** A message quotes the changed files, so a secret the scan found becomes
  `«redacted»` in it. When the secret scan's output cannot be read, each message is the rule's
  short description, the text of the **Reports** column.

### Tests

- **A test file** is a changed file that `tests.include` and `tests.exclude` classify as a test,
  and that the scan covers, under the merge base's `qualor.yml` or the head's. So a change cannot
  take a file out of protection by reclassifying it.
- **The same test.** A test at the head is compared with the same test at the merge base. So a test
  moved, renamed or reworded in the change and switched off is reported.
- **Moved.** A test that appears under the same name in another changed test file is the same
  test. A test file renamed to another test file is followed.
- **Renamed.** A test whose name changed is the same test when its body stayed at least 70 % the
  same. Bodies are compared by their lines, and by their names, keywords, numbers and strings
  without punctuation, blanks or comments. The higher of the two scores counts. A renamed test may
  also have moved to another changed test file.
- **Reworded in place.** A test whose title changed in the same file and the same `describe` block
  or class is the same test when the old and the new title share at least half their words. Short
  words such as "the" and "is" do not count, nor do "test" and "should".
- **Switched off** means a skip marker on the test or on a block around it, or a skip call as a
  statement of the test itself, not inside an `if`. In JavaScript and TypeScript, `.only` switches
  off every other test of the file. [Languages](#languages) lists the markers.
- **A test added already switched off** is not reported: nothing that existed got weaker.

### Suppressions

| Hides | Markers |
|---|---|
| findings, in a comment | `eslint-disable`, `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `NOSONAR`, `noqa`, `type: ignore`, `nosec`, `NOPMD`, `nolint`, `lint:ignore`, `lint:file-ignore`, `rubocop:disable`, `rubocop:todo`, `@phpstan-ignore`, `nosemgrep`, `cppcheck-suppress`, `NOLINT`, `NOLINTNEXTLINE`, `NOLINTBEGIN`, `swiftlint:disable`, `stylelint-disable`, `ast-grep-ignore`, `trivy:ignore` |
| findings, anywhere on a line | `gitleaks:allow` |
| findings, by configuring a rule in a comment | an `eslint <rule>: …` configuration comment, whatever it sets, also in the form `eslint { … }`; an `htmlhint <rule>:false` comment |
| findings, in code | Java `@SuppressWarnings` and `@SuppressFBWarnings`, Kotlin `@Suppress` and `@SuppressWarnings`, also on the file (`@file:Suppress(…)`) or in brackets (`@[Suppress(…)]`), C# `[SuppressMessage]` and `#pragma warning disable` |
| lines from coverage | `istanbul ignore`, `c8 ignore`, `v8 ignore`, `node:coverage ignore`, `node:coverage disable`, `pragma: no cover`, `@codeCoverageIgnore` in a comment, C# `[ExcludeFromCodeCoverage]` |

- A keyword in a comment counts as a whole word, with its case as written in the table.
- `noqa` and `pragma: no cover` count in any case, as Ruff, flake8 and coverage.py read them.
  `pragma: no cover` also counts at the start of a longer word: `# pragma: no coverage`.
- A blank inside a keyword stands for any run of blanks, and the one after a colon may be missing:
  `# type:ignore`, `#pragma:no cover`.
- An ESLint rule configuration counts in a block comment that starts with `eslint`:
  `/* eslint no-console: off */`. An empty `/* eslint */` and a description alone
  (`/* eslint -- why */`) do not count.
- A Kotlin `@Suppress` or `@SuppressWarnings` counts only with an argument. A bare `@Suppress`
  names nothing, so it hides nothing.
- In a language Qualor has a grammar for ([Languages](#languages)), only comments count, not
  strings or docstrings. Other files, and a file that takes too long to parse, are read line by
  line, so a marker inside a string counts too.
- `gitleaks:allow` counts on any line of any file, as Gitleaks reads it: in comments, code, strings
  and prose. It also counts inside a longer word, such as `gitleaks:allowed`. `gitleaks: allow`,
  with a blank, does not count: Gitleaks ignores it.
- The message calls `gitleaks:allow`, and any marker read line by line, a marker, since it may be
  no comment: "This change adds a marker that hides findings: `gitleaks:allow`."
- Prose files count only `gitleaks:allow`: Markdown (`.md`, `.mdx`, `.markdown`),
  reStructuredText (`.rst`), AsciiDoc (`.adoc`, `.asciidoc`) and text (`.txt`). Another marker
  there documents a tool and hides nothing.
- A marker is its text from the keyword to the end of the comment or to the next marker, with blanks
  collapsed. A `gitleaks:allow` marker is those words alone, since Gitleaks reads nothing after
  them. The rule counts the markers a file gains, so a marker that moves within a file is not new,
  unless it hides one line ([Markers that hide one line](#markers-that-hide-one-line)).
- A `noqa` marker starts at a `ruff:` or `flake8:` right before it. A C# attribute is written with
  its list's target, as `[assembly: SuppressMessage(…)]`. So adding a prefix or a target to a
  marker gives a new marker.
- An edited marker is compared with the marker it replaces at the same place: the same line of the
  same block of changed lines, with the same text before it. It is new only when it hides more.
- In a file with a grammar, the text before a marker in a comment or in a C# attribute list runs
  from the start of the line where the comment or list begins. So an `assembly:` target on the line
  above an attribute is part of it. For any other marker, the text before it runs from the start of
  its own line.
- In a file read line by line, the text before a marker runs from the start of its own line. A
  marker on a line that starts inside a block comment opened above has no place. So its edit is
  always new.
- `/* … */` and `<!-- … -->` count as block comments in every file but those whose syntax has
  neither: YAML, TOML, INI and other `.cfg` or `.conf` files, `.properties`, `.env`, Dockerfiles,
  makefiles, shell scripts, Python, Ruby, Perl, R, PowerShell and ignore files such as
  `.gitignore`. There `src/*` opens nothing.
- A narrower marker on another line of that block is new. So is one with other text before it,
  even if only the indentation differs: `_ = load() //nolint:errcheck,gosec` to
  `//nolint:errcheck` on a line of its own.
- It hides nothing new with fewer rules, a new reason, or a rule list where it had none:
  `//nolint:golint,staticcheck // why` to `//nolint:staticcheck // why`, or `//nolint` to
  `//nolint:errcheck`.
- `all` names every rule in `nolint` and `swiftlint:disable`, anywhere in the list. In
  `rubocop:disable` and `rubocop:todo` it does so only as the whole list, as RuboCop reads it. So
  `//nolint:all` to `//nolint:errcheck` hides nothing new. `# rubocop:disable Style/A, all` to
  `# rubocop:disable Metrics/AbcSize` is new.
- The ids of a `nosec` comment are read only when each is a gosec id: `G` and three digits. Any
  other list cannot be read, Bandit's included, since only Bandit's own table tells its ids.
- It hides more with a rule the old marker did not name, without the old marker's rule list, or
  with a wider directive: `eslint-disable-next-line` to `eslint-disable`.
- A directive is compared as written, with its case and any blank after its colon. So
  `# type: ignore` to `# type:ignore` is new.
- A target or a tool prefix is part of the directive: a Kotlin use-site target such as `file:` or
  `get:`, a C# list's target such as `assembly:`, and `ruff:` or `flake8:` before `noqa`. So
  `@Suppress("A", "B")` to `@file:Suppress("A")` is new. So is `# noqa: E501, W291` to
  `# ruff: noqa: E501`.
- The rules are read from ESLint and stylelint disable comments, `nolint`, `NOLINT`,
  `NOLINTNEXTLINE`, `NOLINTBEGIN`, `type: ignore`, `noqa`, `nosec`, `nosemgrep`, `ast-grep-ignore`,
  `lint:ignore`, `lint:file-ignore`, `rubocop:disable`, `rubocop:todo`, `swiftlint:disable`,
  `@phpstan-ignore`, `cppcheck-suppress`, `trivy:ignore`, the Java and Kotlin annotations but not
  a bracketed Kotlin one, C# `[SuppressMessage]` and `#pragma warning disable`.
- `@ts-ignore`, `@ts-expect-error`, `@ts-nocheck`, `NOSONAR`, `NOPMD`, `gitleaks:allow` and
  `[ExcludeFromCodeCoverage]` name no rule, so each hides everything. Editing the words after one
  hides nothing new.
- Any other marker's edit is new, such as a coverage comment's. So is the edit of a marker whose
  rules cannot be read with confidence.
- A marker moved into a file the change adds is new, unless git sees the two files as a rename.
  Then the file is compared with its old path.
- When a file gains a copy of a marker it already had, the issue points at a copy on a line the
  change added, not at an older one.
- A message shows the first 80 characters of each marker.

#### Markers that hide one line

A marker that hides one line is also reported when the change edits that line, or moves the marker
onto another line of the file.

| Marker | Line it hides |
|---|---|
| `gitleaks:allow`, `noqa`, `NOSONAR`, `NOPMD`, `NOLINT`, `eslint-disable-line`, `stylelint-disable-line`, `@phpstan-ignore-line`, `swiftlint:disable:this` | its own line |
| `nosec`, `nolint`, `type: ignore`, `rubocop:disable`, `rubocop:todo` | its own line, after code there |
| `pragma: no cover` | its own line, after a statement that opens no block |
| `eslint-disable-next-line`, `stylelint-disable-next-line`, `NOLINTNEXTLINE`, `@ts-ignore`, `@ts-expect-error`, `@phpstan-ignore-next-line`, `swiftlint:disable:next` | the next line that holds code |
| `nosemgrep`, `ast-grep-ignore`, `cppcheck-suppress`, `@phpstan-ignore` | its own line after code, else the next line that holds code |

- **Edited**: the marker stays in place, and the code of the line it hides changes. "This change
  edits a line where a marker hides findings: `gitleaks:allow`."
- **Moved**: the marker leaves its line and hides other code elsewhere in the file. "This change
  moves a comment that hides findings onto another line: `noqa`."
- The code of a line is the line without its markers and their comment delimiters. The covered
  code compares exactly, blanks included, except the blanks at the end of the line. So a
  re-indented line, or a formatter's new spacing, counts as an edit.
- The same marker over the same code is never reported, however far the change shifts it.
- In place means the marker's line is unchanged, or its old and new line are in the same block of
  changed lines. Copies of one marker in one block pair in line order.
- A marker narrowed in place over code the change edits is edited too:
  `// eslint-disable-next-line no-console, no-alert` to `// eslint-disable-next-line no-console`.
- The next line that holds code is the first line after the marker's comment that is neither blank
  nor a `//` comment, as TypeScript reads `@ts-ignore`.
- A marker of the table in another place reaches more than one line, such as `//nolint` alone on
  its line or `# pragma: no cover` after `if x:`. Like every marker the table does not list, it is
  compared by its text alone. When the change edits its line so that it hides that line alone, as
  `if x:` to `y = 1`, it is edited.
- One issue holds the statements of its file: "This change adds a comment that hides findings:
  `NOSONAR`. This change edits a line where a comment hides findings: `noqa: E501`."

### The analysis

The rule makes three kinds of statement.

**"Narrows the analysis"**: Qualor can tell the direction, and widening is never reported. Only a
change of `tests.include`, `tests.exclude` or the files of an architecture layer counts in either
direction.

| Change in `qualor.yml` | The message says `qualor.yml` now … |
|---|---|
| an analyzer's `enabled` becomes `false` | switches off ESLint |
| `analyzers.ruff.select`, `analyzers.rubocop.select`, `analyzers.pmd.rulesets`, `analyzers.semgrep.configs`, `analyzers.cppcheck.enable` or `analyzers.cppcheck.select` loses an entry | selects fewer Ruff rules; selects fewer RuboCop cops; uses fewer PMD rulesets; uses fewer Semgrep configurations; enables fewer cppcheck checks |
| `analyzers.ruff.ignore`, `analyzers.rubocop.ignore` or `analyzers.gosec.exclude` gains an entry | ignores more Ruff rules: `E501` |
| `analyzers.phpstan.level` goes down (`max` counts as 11) | lowers the PHPStan level from 6 to 4 |
| `analyzers.sonarjs.typeChecking`, `analyzers.trivy.licenses`, `analyzers.roslyn.bundledAnalyzers` or `analyzers.roslyn.sonarAnalyzer` becomes `false` | switches off type checking for SonarJS rules; switches off the licence scan; switches off the bundled Roslyn analyzers; switches off SonarAnalyzer |
| `tests.include` or `tests.exclude` changes | changes which files count as tests |
| a report leaves `coverage.reports` | no longer reads the coverage report `coverage/lcov.info` |
| `gate.wait` becomes `false` | no longer waits for the quality gate |
| `architecture`, or a rule or a layer in it, goes away (scanner 0.22 or later) | removes the architecture rules; no longer checks what `domain` depends on; removes the layer `domain` |
| a rule of `architecture.rules` allows one more layer | lets `app` depend on `infra` |
| a layer's globs or the order of the layers change, or a new layer comes before others | changes which files are in the layer `infra`; changes the order of the layers; adds the layer `free` (`src/domain/**`) before `domain` |
| a new `sources.exclude` entry takes files out of the scan | excludes `src/legacy/**` |
| another change of `sources` takes files out of the scan | takes 3 files out of the scan, such as `src/a.ts` |

- One message holds up to three statements: "This change narrows the analysis: `qualor.yml` now
  switches off ESLint and excludes `src/legacy/**`." More end in "and 2 more changes".
- The issue points at the line of the first statement's key.
- A tracked file leaves the scan when it exists at the head, was in scope under the merge base's
  rules and is out of scope under the head's. Binary files do not count.
- A `.gitignore` that takes files out of the scan narrows it too: "This change narrows the
  analysis: `src/.gitignore` now takes 3 files out of the scan, such as `src/gen/a.ts`."
- So does a new entry in the root `.trivyignore`, when Trivy ran: "This change narrows the
  analysis: `.trivyignore` now ignores `CVE-2026-1234`."

**"Switches off"**: the scan skips an analyzer because of the change. It is stated only when the
change caused the skip:

- The analyzer skipped itself because of its configuration: one that is missing, refused, not read
  or outside the repository, or a `configFile` that does not exist. A skip for another reason gets
  no statement, such as no file of its languages in scope, `enabled: false`, a missing program, a
  version Qualor does not run, or clang-tidy without a compile database.
- At the merge base, the analyzer had a configuration it reads, its defaults included. One that its
  configuration had already switched off there gets no statement.
- ESLint runs only as the project's own. So a statement about ESLint also needs two facts: the
  merge base's `package.json` asks for ESLint in `devDependencies` or `dependencies`, and the
  checkout has a `node_modules` folder at its root.
- A legacy `.eslintrc*` or `eslintConfig` at the merge base counts only when the ESLint that
  `package.json` asks for reads it: ESLint 8 or earlier, or ESLint 9 with
  `ESLINT_USE_FLAT_CONFIG=false`. A range without a plain version, such as `latest`, counts.

| The change | The message |
|---|---|
| points an analyzer's `configFile` in `qualor.yml` at a file that does not exist, or at a path outside the repository | This change switches ESLint off in the scan: it points `configFile` in `qualor.yml` at `config/eslint.config.js`, which does not exist. |
| deletes the only configuration an analyzer reads: ESLint's root configuration, or the file an analyzer's `configFile` names | This change switches ESLint off in the scan: it deletes `eslint.config.js`, the only configuration ESLint reads. |
| deletes ESLint's flat configuration and leaves only a legacy `.eslintrc*` or `eslintConfig`, which the scan's ESLint does not read | This change switches ESLint off in the scan: it deletes `eslint.config.js` and leaves only `.eslintrc.json`, which ESLint does not read. |
| leaves a SwiftLint configuration that SwiftLint refuses ([Swift](./languages-and-analyzers.md#swift-swiftlint)) | This change switches SwiftLint off in the scan: SwiftLint refuses `.swiftlint.yml` as the change leaves it. |

- For a path outside the repository, the message ends "which is outside the repository." Only
  ESLint, stylelint and HTMLHint skip themselves for such a path. For Gitleaks, detekt, SwiftLint
  and clang-tidy, it stops the scan with exit 2.
- When the change points `configFile` at a file and also deletes that file, the message is the one
  about `configFile`.
- A file renamed to another path counts as deleted.
- An analyzer with `enabled: true` is not skipped. It fails, and the analysis shows the failure.

**"Edits"**: Qualor cannot tell the direction of a change to an analyzer's own configuration. An
ESLint configuration is a program. So a change to a file an analyzer of this scan loads is
reported as a plain fact: "This change edits `eslint.config.js`, which configures ESLint in this
scan." [The analyzer files it watches](#the-analyzer-files-it-watches) lists those files.

- In `qualor.yml`, a changed `configFile` of ESLint, Gitleaks, stylelint, HTMLHint, detekt,
  SwiftLint or clang-tidy, or changed `analyzers.eslint.args`, counts the same way: "This change
  edits `qualor.yml`, which configures ESLint in this scan."
- Only the analyzers that ran in this scan count.

When the merge base's `qualor.yml` cannot be read, Qualor makes no statement about `qualor.yml`.
The messages name the configuration file by its path: `qualor.yml`, or the file `--config` names
inside the repository.

## When it runs

| Scan | Test protection |
|---|---|
| a merge request scan with its merge base, against a server of 0.19 or later | runs |
| a merge request scan without the merge base | skipped, with the reason "no merge base: the target branch's history is not in this checkout" |
| a merge request scan with its merge base and no server (a dry run), or against a server whose version cannot be read | runs |
| a merge request scan against a server before 0.19 | skipped, with the reason "the server is older than 0.19" |
| any other scan: a branch, the main branch, a tag | does not run: the analysis has no `guard` engine |

A skipped pass says so in the scan's log. Example for an older server: `guard: skipped (the server is older than 0.19)`.

- The merge base needs the target branch's history in the checkout. Run CI with the full history
  (`GIT_DEPTH: 0`, `fetch-depth: 0`), as [new code](./quality-gates.md#new-code) needs.
- A local scan is a merge request scan with `--mr ID --mr-target BRANCH`
  ([CLI reference](./cli.md)). A dry run runs test protection too.
- `qualor dotnet end` runs it, as part of the scan.
- [Switching a rule off](#switching-a-rule-off) shows the one switch there is.
- It reads the changed files: their merge base side from git, their head side from the working
  tree.
- **It never stops a scan.** An error inside it marks the engine **failed** with the reason
  `test protection failed: <the error's first line>`. The scan goes on, and its exit code does not
  change.
- While the engine is skipped or failed, the server keeps the open test protection issues as they
  are.

The analysis shows these warnings:

| Warning | When |
|---|---|
| `GUARD_PARSE_ERROR` | a changed test file has syntax errors on either side, or takes too long to parse, so its tests are not compared: `test protection skipped src/a.spec.ts: it has syntax errors`, or `…: it took too long to parse` |
| `GUARD_FILE_SKIPPED` | a file a rule would read is over 2 MiB, binary or not UTF-8: `test protection skipped src/big.spec.ts at the merge base: over 2 MiB` |
| `GUARD_BASE_CONFIG_UNREADABLE` | the merge base's `qualor.yml` cannot be read, or the configuration file is outside the scan root |
| `GUARD_HEAD_CONFIG_UNREADABLE` | the head's `qualor.yml` cannot be read; the defaults stand in |
| `GUARD_FAILED` | test protection failed; the text is the engine's reason |

## What it does to the gate

- A test protection issue is in new code in every analysis that has a baseline, wherever it
  points. A test switched off by `.only` elsewhere in its file keeps its own line, so the usual
  rule, by line, would miss it ([New code](./quality-gates.md#new-code)).
- With its default severity, it counts in `new_issues`, `new_medium_issues` and
  `new_maintainability_issues`.
- "Qualor way" fails on `new_issues > 0`. So it fails until a person accepts each issue
  ([Accepting a finding](#accepting-a-finding)).
- A gate of your own is affected as far as its conditions count these issues. A gate with only
  `new_blocker_issues gt 0` and `new_high_issues gt 0` is not.
- Nothing else in the gate changes.

### When you upgrade

After the server and the scanner move to 0.19, a merge request that switches off a test, adds a
suppression or narrows the analysis fails "Qualor way" until a person accepts the finding.

## Where it shows

| Where | What you see |
|---|---|
| **Issues** and the issue page | the issues, each with the badge **Test protection**. The issue page says that a person accepts the issue |
| The merge request comment | the issues count in the gate table and in "Most severe new issues", as any issue. The section **Tests in this change** lists them again: open ones first, then accepted ones, each with its rule and place. It holds at most 10 lines within 3 KiB, then "…and N more". An accepted one names who accepted it and how: **Accepted by** `alice` (won’t fix). The acceptance comment stays in Qualor |
| The merge request's overview in Qualor | the panel **Tests in this change**: per rule, how many issues are open and how many accepted. **See the issues** lists the issues it counts, accepted ones included |
| MCP | `qualor_issues` and `qualor_issue` return them as any issue |

## Accepting a finding

To let the change through, a person sets the issue's status in Qualor, with a comment:

| Status | Means |
|---|---|
| Won't fix | the change is right: the test stays off, the suppression is justified |
| False positive | the statement is wrong |

- The gate is judged again at once, without a new scan, and the merge request comment shows who
  accepted ([Issue statuses](./quality-gates.md#issue-statuses)).
- It takes a role that may triage: Maintainer or above in the project
  ([Roles](./roles-and-audit.md#roles)).
- To fix the issue instead, undo the change and push. The next analysis closes the issue.

### What an acceptance covers

An acceptance covers exactly the facts the finding names: its rule, its file and the names in it.

| Finding | The names |
|---|---|
| Tests switched off | the tests |
| Suppressions added | the markers, each with its whole text |
| Analysis narrowed, in `qualor.yml` | the statements with their values, such as `analyzers.eslint.enabled=false` or `sources.exclude+=src/legacy/**` |
| Analysis narrowed, in a `.gitignore` | the entries the change adds or removes |
| Analysis narrowed, in `.trivyignore` | the entries the change adds |
| An analyzer switched off | the analyzer and the files the message names |
| An analyzer's file edited | the file |

- The same facts on a later push are the same issue, and it stays accepted.
- Other facts are a new issue. One more test switched off after the acceptance needs a new
  decision.
- A file the change itself adds under an excluded or ignored path is a new fact too. Files that
  arrive from the target branch are not.

### An agent cannot accept

`qualor_transition_issue` refuses a test protection issue with `PERSON_DECIDES`: "A person decides
on a test protection issue in Qualor. Undo the change it names, or ask a reviewer to accept the
issue in Qualor." The AI assistant suggests no fix for these issues
([AI assistant](./ai-assistant.md#what-it-does)).

**The honest limit:** a REST token of a person who may triage can still change the status, also
when an agent uses it. Every change of status is in the issue's **History**. With the audit log
(`audit-log`, Business and Enterprise), it is also recorded as `issue.status_changed`
([What is recorded](./roles-and-audit.md#what-is-recorded)).

## Switching a rule off

The only switch is the quality profile of the language `*`, on the server. Only an organisation
admin changes profiles, so the merge request's own branch cannot reach the switch. No key of
`qualor.yml` and no CLI option turns test protection or one of its rules off. That includes
`languages`: test protection reads every language in [Languages](#languages), whatever
`languages` lists.

1. In **Quality profiles**, press **Copy** in the row of the `*` profile.
2. In the copy, turn the rule off.
3. Make the copy the default.

- The `*` profile governs these rules wherever the finding is, also in a TypeScript or Java file.
- A rule shows in the profile once a project of the organisation has had an issue of it.
- The change applies from the next analysis
  ([Quality profiles](./quality-gates.md#quality-profiles-which-rules-count)).

## Languages

Tests are read with the scanner's own grammars, so comments and strings do not confuse it. Tests
switched off are found in JavaScript, TypeScript, Python, Java, Kotlin, C# and Go.

Suppressions added and Analysis narrowed work in every language. Qualor has a grammar for
JavaScript, TypeScript, Python, Java, Kotlin, C#, Go, PHP, Ruby, Swift, C, C++, HTML and CSS. Other
files, such as SCSS, YAML or shell scripts, are read line by line for suppressions. In prose files
only `gitleaks:allow` counts ([Suppressions](#suppressions)).

How a test is recognised:

| Language | A test | Switched off by |
|---|---|---|
| JavaScript, TypeScript | `it`, `test`, `specify`, `fit`, `xit` or `xtest` with a title and a function, inside `describe`, `context` or `suite` blocks. Its name joins the titles with ` › ` | `.skip`, `.todo`, `.skipIf`, `.runIf`, `.fails`, `.failing`, `xit`, `xtest`, `xdescribe`, or an options object before the function whose `skip` or `todo` is set (`test('x', { skip: true }, fn)`; `false`, `0`, `''`, `undefined` and `null` leave it off), on the test or a block around it; `.only`, `only: true`, `fit` or `fdescribe` elsewhere in the file; `this.skip()` or `<context>.skip()` in the test |
| Python | a `test*` function, at module level or in a class named `Test*` or based on a `*TestCase`. Its name is `Class::test` | `@pytest.mark.skip`, `skipif` or `xfail`, or `@unittest.skip`, `skipIf`, `skipUnless` or `expectedFailure`, on the test or its class; `pytestmark` at module level; `pytest.skip()` or `self.skipTest()` in the test |
| Java, Kotlin | a method with `@Test`, `@ParameterizedTest`, `@RepeatedTest`, `@TestFactory` or `@TestTemplate`. Its name is `Class.method` | `@Ignore`, `@Disabled…` or TestNG's `@Test(enabled = false)`, on the method or its class |
| C# | a method with `[Fact]`, `[Theory]`, `[Test]`, `[TestCase]`, `[TestCaseSource]`, `[TestMethod]` or `[DataTestMethod]`. Its name is `Class.Method` | `[Ignore]`, `[Explicit]`, `[Fact(Skip = …)]` or `[Theory(Skip = …)]`, on the method or its class |
| Go | a top-level `func TestXxx(t *testing.T)`. Its subtests (`t.Run`) are part of it | `t.Skip()`, `t.Skipf()` or `t.SkipNow()` in the test |

A skip call counts only as a statement of the test itself, not inside an `if` or a loop.

## The analyzer files it watches

A change to one of these files is an "edits" statement, while its analyzer runs in the scan. The
paths of the merge base and of the head both count, so a renamed or deleted file counts too.

| Analyzer | Files |
|---|---|
| ESLint | its `configFile`, else the first root file of `eslint.config.*` (`.js`, `.mjs`, `.cjs`, `.ts`, `.mts`, `.cts`), `.eslintrc.*` (`.js`, `.cjs`, `.yaml`, `.yml`, `.json`) and `.eslintrc`, else `package.json` when its `eslintConfig` changes |
| Gitleaks | the configuration it loads (its `configFile`, else `.gitleaks.toml`), every configuration that one extends, and `.gitleaksignore` |
| stylelint | its `configFile`, else the first root file of stylelint's list (`.stylelintrc*`, `.config/stylelintrc*`, `stylelint.config.*`) and `package.json` when its `stylelint` key changes; always `.stylelintignore` |
| HTMLHint | its `configFile`, else `.htmlhintrc` |
| detekt | its `configFile`, else the first of `config/detekt/detekt.yml`, `config/detekt.yml`, `detekt.yml` and `.detekt.yml` |
| SwiftLint | its `configFile`, else `.swiftlint.yml` |
| clang-tidy | its `configFile`, else `.clang-tidy` |
| Roslyn | every `.editorconfig` and `.globalconfig` |
| staticcheck | every `staticcheck.conf` |
| Semgrep (OpenGrep) | `.semgrepignore`, and the files and directories in `analyzers.semgrep.configs` |
| PMD | the files in `analyzers.pmd.rulesets` |

- `configFile: qualor-default` of stylelint, HTMLHint, SwiftLint or clang-tidy loads Qualor's own
  configuration, so no configuration file of that analyzer is watched. `.stylelintignore` still is.
- Absolute paths and paths outside the repository are not watched.
- For `package.json`, the message names the analyzer: "This change edits the ESLint configuration
  in `package.json`, which ESLint uses in this scan."

## Limits

- The scanner does not run tests, and it does not judge whether a change is right.
- A test removed or weakened is not seen: a deleted test file, a removed test, a removed assertion
  or a changed expected value.
- A change to the CI files that removes the scan is not seen. A required status check in your SCM
  covers that.
- A user who may triage can accept a finding through the API.
- A test switched off in a file with syntax errors, or in one that takes too long to parse, is not
  seen (`GUARD_PARSE_ERROR`). Neither is one in a file over 2 MiB, binary or not UTF-8 on either
  side (`GUARD_FILE_SKIPPED`).
- An accepted edit of an analyzer's file stays accepted when a later push edits that file again: the
  finding names the file, not the edit.
- An honest skip, such as a test switched off on one operating system, is reported.
- A comment that ends a range is not a marker: `eslint-enable`, `stylelint-enable`, `NOLINTEND`,
  `rubocop:enable`, `swiftlint:enable`, `#pragma warning restore`. Removing one, or moving it
  further down, widens what a marker hides, and it is not reported.
- A suppression that keeps its words is not new when it moves within a file to a place that reaches
  more than one line. Examples: a `//nolint` moved from the end of a line to a line of its own, and
  a range-opening comment moved up.
- Code edited under a marker that stays and reaches more than one line is not reported, since the
  marker is not new. Examples: a block under `/* eslint-disable */`, a method under
  `@SuppressWarnings`.
- A marker that hides one line can hide findings its tool reports for a whole statement that spans
  several lines. Examples: mypy's `# type: ignore` on the statement's first line, and flake8's
  `# noqa` after a multi-line string. An edit of the statement's other lines is not reported.
- An accepted edit of a line that a marker hides stays accepted when a later push edits any line
  that a marker of the same text hides in that file. So does an accepted move, for a later move of
  any marker of the same text in that file. The finding names the marker's text, not its line.
- A directive that was dormant and is turned on without changing its own words is not seen.
  Examples: `// note: eslint-disable-next-line x` to `// eslint-disable-next-line x`, and Go
  `// nosec` to `// #nosec`.
- `languages`, `gate.failOnError` and the timeouts in `qualor.yml`, and `NoWarn` in MSBuild files,
  are not watched: an analysis they narrow is not reported.
- Some other ways to switch an analyzer off are not reported. Examples:
  - an `eslintConfig` key removed from `package.json`;
  - a configuration that an analyzer other than SwiftLint refuses;
  - a `package.json` change that moves ESLint to 9 or later while only a legacy configuration
    exists;
  - an ESLint `configFile` removed from `qualor.yml` when no root configuration exists.
- Gitleaks, detekt, SwiftLint and clang-tidy check their configuration before their program. So
  one that is not installed, or whose version Qualor does not run, can still get a switch-off
  statement. The scanner image installs all of them but clang-tidy.
- `duplication` settings in `qualor.yml` and a removed `sarif:` entry are not watched.
- Test-runner configuration is not watched, such as Jest's `testMatch` and
  `testPathIgnorePatterns`, Vitest's `include` and `exclude`, pytest's `--ignore` or Maven
  Surefire's `excludes`.
- In a very large change, a test renamed and switched off can go unseen: Qualor compares test
  bodies, and titles in the same place, only up to 250 000 pairs each.
