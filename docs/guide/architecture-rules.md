# Architecture rules

Architecture rules report an import that crosses a boundary between the layers of your project. You
name the layers in `qualor.yml` and say which layers each may depend on. An import that breaks a
rule is an issue on its line. Old ones stay visible, and a merge request fails only on new ones, as
with any other issue.

They need a scanner 0.22 or later. An older one refuses `qualor.yml` with an `architecture` section
(exit code 2).

## Set up

Add the layers and the rules to `qualor.yml`:

```yaml
version: 1
architecture:
  layers:
    domain: src/domain/**
    app: [src/app/**, src/jobs/**]
    infra: src/infra/**
  rules:
    domain: []          # depends on no other layer
    app: [domain]       # depends on domain only
                        # infra has no rule: it may depend on anything
```

Then scan, or run `qualor check --all-lines src/app/orders.ts` on one file. An import of
`src/infra/db.ts` in `src/app/orders.ts` gives:

> Layer `app` imports `../infra/db` from layer `infra`. `qualor.yml` lets `app` depend only on
> `domain`.

In an existing project, start with the rule that matters most. A coding agent can propose the layers
from your code: [Write architecture rules](./ai-prompts.md#write-architecture-rules).

## How it decides

| Question | Answer |
|---|---|
| Which layer is a file in? | The first layer in the list that matches it. So a narrower layer goes first: `ports: src/domain/ports/**` before `domain: src/domain/**`. |
| What may a layer depend on? | Itself and the layers in its rule. A layer without a rule may depend on anything. |
| What about a file in no layer? | Its imports are not checked, and any layer may import it. |
| What about libraries? | They are in no layer, so any layer may import them. |
| What about tests? | Test files (`tests.include`) are not checked, and a package or namespace is judged without them. |

- **Layers.** Up to 100, each with one glob or a list of globs. A name starts with a letter and has
  letters, digits, `.`, `_` and `-`. A glob cannot leave files out with `!`: put them in a layer
  before this one.
- **A folder** is written with `/**`. A layer without files gives the warning
  `ARCHITECTURE_LAYER_EMPTY`, as its rule protects nothing: its globs match no file, or the layers
  before it take them all.
- **A rule** that names a layer not in the list is a configuration error (exit code 2).

## Languages

| Language | Read | How an import finds its file |
|---|---|---|
| JavaScript, TypeScript | `import`, `export … from`, `require('…')`, `import('…')`, also type-only imports | relative paths, `paths` and `baseUrl` of the nearest `tsconfig.json` or `jsconfig.json` (with `extends` and `references`), workspace packages (`workspaces`, `pnpm-workspace.yaml`) and `workspace:`, `file:` or `link:` dependencies |
| Python | `import`, `from … import` | relative imports, then from the folders above the file, their `src`, and the packages of the repository's other projects |
| Java | `import`, `import static`, wildcards | the `package` line and the types of the `.java` and `.kt` files in a folder of that name |
| C# | `using`, `using static`, aliases, `global using` | the namespaces that the repository's `.cs` files declare |
| Go | `import` | the module path of the repository's `go.mod` files |

An import can stand for several files, such as a Java package or a C# namespace. It is reported only
when all of them are in layers that the rule does not allow.

### When a library has the same name as your code

In doubt the import is the library, and is not reported:

- **The platform** goes first: Node.js modules (`events`), Python's standard library (`logging`),
  `java.*`, `javax.*`, `jakarta.*`, `kotlin.*` and `kotlinx.*`, `System.*` and `Microsoft.*`.
- **npm:** a dependency that `package.json` lists goes before a file under `baseUrl`. Your own
  `paths` alias goes before both. A workspace package counts only when the listed version can mean
  it: `^4.18.0` is not a fixture without a version.
- **C#:** a namespace is yours when it has the name or the `RootNamespace` of the project that
  declares it, or starts like the others of that project (`Acme` for `Acme.Infra`). So
  `namespace Serilog;` around your extension methods stays the library's. So does a namespace that
  starts with the id of a referenced NuGet package, unless the project's own name is in it.
- **Go:** a module that `go.mod` requires is a library, also when its path starts like yours.
- **Python:** a package of the file's own project goes before one of the same name in another
  project, also when the module is missing. Another project counts only with its packages, not with
  a single file such as `celery.py`. When several projects have the module, the import stands for all
  of them. A folder without `__init__.py` counts only through the modules in it.

## The issue

| | |
|---|---|
| Rule | `architecture:forbidden-dependency` |
| Severity, quality | medium, maintainability |
| Shown as | **Architecture** |

- Change the severity or switch the rule off in the quality profile of the language `*`. It covers
  every language ([Quality profiles](./quality-gates.md#quality-profiles-which-rules-count)).
- Accept a single issue like any other, with a reason.

## Coding agents

`qualor check` and the [coding agent hooks](./agent-hooks.md) check the files an agent changed. The
agent gets the message above and is told to move the code, not to change the rules.

If a merge request loosens the rules, [test protection](./test-protection.md#the-analysis)
reports it, and a person decides. That covers a removed rule or layer, one more allowed layer, and
other files in a layer.

## Turn the rules off

Empty the rules first (`rules: {}`) and scan the main branch once: this closes the open issues. Then
remove the section. Without the section the scanner has nothing to say about architecture, so issues
that are still open stay open.

## Limits

- Only import statements count. A class used by its full name without an import, reflection,
  dependency injection by name and an import with a computed path are not seen. Nor are types of the
  same Java package or of an enclosing C# namespace, which need no import.
- JavaScript aliases are read from `tsconfig.json` and `jsconfig.json` only, not from Vite or webpack
  settings. `imports` (`#name`) of `package.json` are not read.
- The imports inside `.vue`, `.svelte` and `.razor` files are not checked. Other files can import
  `.vue` and `.svelte` files.
- Generated code that is not in git is known by its folder in JavaScript, TypeScript and Go only. A
  C# namespace that a `.proto` file names (`csharp_namespace`) is never reported, as any project can
  generate its own copy.
- Folders that are symbolic links are not followed.
- In Python, a folder with `__init__.py` is where imports start only when it has a project file
  (`pyproject.toml`, `setup.py`, `requirements.txt`, `Pipfile` or `manage.py`).
- Files over 1 MiB are not read. A file that takes over 10 seconds to parse fails the check, as
  its issues would look fixed. Take such a file out with `sources.exclude`.
- The check stops after 5 minutes. If it runs out of time or fails, the scan uploads its report,
  the open issues stay as they are, and the scan exits with code 3.
- The rules cover one project. The editor extensions do not show these issues as you type.
