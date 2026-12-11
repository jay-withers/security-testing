/**
 * Accepted risks: never open, new or resolved; the digest lists them apart with
 * their reason. A reason must point at where the decision is written down.
 * `app` is the full container app name (`ca-finances-dev`),
 * a static target's name (`health`), or "*".
 */
export interface Accepted {
  readonly rule: string;
  readonly risk: string;
  readonly reason: string;
  /** Defaults to "*", every app. */
  readonly app?: string;
}

export function covers(entry: Accepted, rule: string, risk: string, app: string): boolean {
  const scope = entry.app ?? "*";
  return entry.rule === rule && entry.risk === risk && (scope === "*" || scope === app);
}

export const ACCEPTED: readonly Accepted[] = [
  {
    rule: "10055-6", // CSP: style-src unsafe-inline
    risk: "Medium",
    reason:
      "Deliberate: scripts are nonce-gated, styles keep 'unsafe-inline' for the " +
      "templates' style attributes (appkit headers.py; health#70)",
  },
];

export function accepted(
  rule: string,
  risk: string,
  app: string,
  entries: readonly Accepted[] = ACCEPTED,
): Accepted | undefined {
  return entries.find((e) => covers(e, rule, risk, app));
}
