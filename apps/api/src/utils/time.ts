/** Current time as Unix seconds */
export const now = (): number => Math.floor(Date.now() / 1000);

/** A stored account revision may represent a change anywhere in its second. */
export function accountRevisionMillis(revisionSeconds: number): number {
  // Bitwarden compares against the wall clock at the start of its last sync.
  // Report the end boundary so changes later in that second trigger another sync.
  return (revisionSeconds > 0 ? revisionSeconds + 1 : revisionSeconds) * 1000;
}

/** Unix seconds → ISO 8601 string */
export const toIso = (unix: number): string =>
  new Date(unix * 1000).toISOString();
