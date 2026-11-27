function majorMinor(version: string): string | null {
  const m = /^(\d+)\.(\d+)\./.exec(version);
  return m ? `${m[1]}.${m[2]}` : null;
}

/**
 * E11: a CLI from qualor.cliPath must have the extension's major.minor version. Returns why the
 * LSP is refused, naming both versions, or null when it matches.
 */
export function versionMismatch(
  extensionVersion: string,
  serverVersion: string | undefined,
): string | null {
  const want = majorMinor(extensionVersion);
  if (want !== null && serverVersion !== undefined && majorMinor(serverVersion) === want) {
    return null;
  }
  return `Qualor's analysis stopped: qualor.cliPath runs Qualor ${serverVersion ?? '(no version)'}, and this extension (${extensionVersion}) needs ${want ?? extensionVersion}.x.`;
}
