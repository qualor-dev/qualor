import { trimTrailingSlashes } from '../trim-slashes';

function base(serverUrl: string): string {
  return trimTrailingSlashes(serverUrl);
}

const seg = encodeURIComponent;

/** The branch's page on the server. */
export function branchUrl(serverUrl: string, projectId: string, branchId: string): string {
  return `${base(serverUrl)}/projects/${seg(projectId)}?branch=${seg(branchId)}`;
}

/** The branch's issue list on the server. */
export function issuesUrl(serverUrl: string, projectId: string, branchId: string): string {
  return `${base(serverUrl)}/projects/${seg(projectId)}/issues?branch=${seg(branchId)}`;
}

/** One issue's page on the server. */
export function issueUrl(serverUrl: string, projectId: string, issueId: string): string {
  return `${base(serverUrl)}/projects/${seg(projectId)}/issues/${seg(issueId)}`;
}
