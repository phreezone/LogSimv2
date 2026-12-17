import { DocHint } from '../docs/DocHint';
import type { ScreenDef } from '../shell/screens';

/** Stand-in for a screen still to be built: what it will do, and where to go meanwhile. */
export function ComingSoon({ screen }: { screen: ScreenDef }) {
  return (
    <section className="card coming">
      <span className="badge">Arrives in phase {screen.phase}</span>
      <h2>{screen.label} is on its way</h2>
      {screen.coming && (
        <ul>
          {screen.coming.map((line) => (
            <li key={line}>{line}</li>
          ))}
        </ul>
      )}
      <div className="row">
        <a className="btn btn-primary" href="/classic">
          Use the classic dashboard
        </a>
        <DocHint path={screen.doc}>Read the guide</DocHint>
      </div>
    </section>
  );
}
