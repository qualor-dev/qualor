# Qualor for VS Code

See your Qualor server's issues in the files you open, and find new issues while you type and when you save.

## What you get

|                       |                                                                                                                                                                          |
| --------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| As you type           | Qualor's code quality rules for C#, Java, Python, JavaScript, TypeScript and Go. Secret detection in every file. Ruff for Python. sonarjs for JavaScript and TypeScript. |
| When you save         | Qualor's security rules. PMD for Java, and staticcheck and go vet for Go, with your own Java 17 or newer and Go.                                                         |
| From your server      | The branch's open issues on the lines where they are now, with the rule description. The Qualor view lists them by file or severity, with the quality gate.              |
| Your team's decisions | False positive and won't fix issues stay hidden.                                                                                                                         |
| Actions               | **Mark as False Positive** or **Mark as Won't Fix**. **Explain Issue** and **Suggest a Fix with AI** ask your AI assistant, and you apply the fix.                       |

## Get started

1. Install the extension.
2. Run **Qualor: Sign In**.
3. Open a file.

Without a server, the local checks still run.

## Requirements

- VS Code 1.91 or later on Windows x64, macOS, Linux x64 or Linux arm64.
- VSCodium, Cursor and Windsurf install the file of their platform from the
  [GitHub release](https://github.com/qualor-dev/qualor/releases) until Qualor is listed on Open VSX.
- Browser sign-in needs a Qualor server 0.18 or later. Servers 0.16 and 0.17 take a personal access token.

## Privacy

It talks only to the Qualor server you sign in to and sends no telemetry.

## Learn more

- [Documentation](https://qualor.dev/docs/vscode)
- [qualor.dev](https://qualor.dev)
- [Source and issues](https://github.com/qualor-dev/qualor)
