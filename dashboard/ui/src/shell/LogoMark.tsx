/**
 * The LogSim mark: a radar sweep that has just picked up a contact. Green is the log
 * data, orange the threat it found (Cortex green and Palo Alto orange; darker steps in
 * the light theme, set by --logo-data and --logo-threat in tokens.css).
 * The favicon in index.html draws the same shape.
 */
export function LogoMark({ size = 22 }: { size?: number }) {
  return (
    <svg className="logo-mark" width={size} height={size} viewBox="0 0 24 24" aria-hidden="true" focusable="false">
      <g fill="none" stroke="var(--logo-data)" strokeLinecap="round" strokeLinejoin="round">
        <path d="M4 4a16 16 0 0 1 16 16" strokeWidth="1.9" opacity=".55" />
        <path d="M4 10a10 10 0 0 1 10 10" strokeWidth="1.9" opacity=".75" />
        <path d="M4 20L15.5 8.5" strokeWidth="2.4" />
      </g>
      <circle cx="4" cy="20" r="1.8" fill="var(--logo-data)" />
      <circle cx="12.5" cy="7.5" r="2.3" fill="var(--logo-threat)" />
    </svg>
  );
}
