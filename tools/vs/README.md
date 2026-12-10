# Qualor for Visual Studio

See your Qualor server's issues in the files you open, and find new issues while you type and when you save.

## What you get

|                       |                                                                                                                                                                 |
| --------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| As you type           | Qualor's code quality rules across C#, Java, Python, JavaScript, TypeScript, and Go, plus secret detection in every file and Python, JS, and TypeScript checks. |
| When you save         | Qualor's security rules, plus PMD for Java and staticcheck and go vet for Go using your installed Java 17+ and Go toolchains.                                   |
| From your server      | The bound branch's open issues in the editor and Error List, with a dedicated Qualor tool window grouped by file or severity and quality gate status.           |
| Your team's decisions | False positive and won't fix issues stay hidden across your team.                                                                                               |
| Actions               | **Mark as False Positive** or **Mark as Won't Fix**, view rule descriptions, **Explain with AI**, and **Suggest a Fix with AI** reviewed in Visual Studio diff. |

## Get started

1. Install the extension and restart Visual Studio.
2. Open a solution or folder and open **View -> Other Windows -> Qualor**.
3. Choose **Sign In** to connect your Qualor server. Local checks run even without a server.

## Requirements

- Visual Studio 2022 (17.0+) or Visual Studio 2026 (18.x) on Windows x64.
- Internet access on first run for a version to download the verified Qualor analyzer runtime (or configure an offline runtime folder in **Tools -> Options -> Qualor**).
- Browser sign-in requires Qualor server 0.18 or later; earlier servers support personal access tokens.

## Privacy

Qualor connects only to the Qualor server you sign in to (plus the one-time SHA-256-verified runtime download from GitHub Releases on first launch) and sends no telemetry.

## Learn more

- [Documentation](https://qualor.dev/docs/visual-studio)
- [qualor.dev](https://qualor.dev)
- [Source and issues](https://github.com/qualor-dev/qualor)
