// Every screen in the shell. `phase` marks screens still to be built (see the build plan);
// until then they show what is coming and point to the classic dashboard.

export interface ScreenDef {
  id: string;
  path: string;
  label: string;
  group: 'Workspace' | 'Simulate' | 'System';
  /** Doc page the docs panel shows on this screen, relative to docs/. */
  doc: string;
  phase?: number;
  /** What the screen will do, shown until it is built. */
  coming?: string[];
}

export const SCREENS: ScreenDef[] = [
  { id: 'overview', path: '/', label: 'Overview', group: 'Workspace', doc: 'using/1-dashboard-tour.md' },
  {
    id: 'storyboard', path: '/storyboard', label: 'Storyboard', group: 'Workspace',
    doc: 'using/3-threats-and-scenarios.md', phase: 3,
    coming: [
      'MITRE ATT&CK techniques that light up when they fire and fade as time passes',
      'Event lanes per source, from 15 minutes back to 24 hours',
      'How often each technique fires, and a sample of the raw event it sent',
      'Fire any technique on demand',
    ],
  },
  {
    id: 'sources', path: '/sources', label: 'Sources', group: 'Workspace',
    doc: 'using/2-run-modules.md', phase: 2,
    coming: [
      'Start or stop one source with its switch',
      'Tick several and start them together with one level, rate, run time and start time',
      'Scale every running rate at once',
      'A run log of every start, stop and change',
    ],
  },
  {
    id: 'plans', path: '/plans', label: 'Plans & schedule', group: 'Workspace',
    doc: 'using/6-schedule.md', phase: 4,
    coming: [
      'Save a set of sources and their settings as a plan',
      'Launch a plan on top of what is running, or in its place, with a preview of the change',
      'Schedules that repeat and survive a restart',
    ],
  },
  {
    id: 'scenarios', path: '/scenarios', label: 'Scenarios', group: 'Simulate',
    doc: 'using/3-threats-and-scenarios.md', phase: 5,
    coming: ['Run attack scenarios and campaigns, as on the classic Threats & Scenarios tab'],
  },
  {
    id: 'baduser', path: '/bad-user', label: 'Bad User', group: 'Simulate',
    doc: 'using/4-bad-user.md', phase: 5,
    coming: ['Focus all activity on one user, as on the classic Bad User tab'],
  },
  {
    id: 'xdr', path: '/xdr-attack', label: 'XDR Attack', group: 'Simulate',
    doc: 'using/7-xdr-attack.md', phase: 5,
    coming: ['Run attack stories on a real workstation, as on the classic XDR Attack tab'],
  },
  {
    id: 'health', path: '/health', label: 'Health', group: 'System',
    doc: 'using/1-dashboard-tour.md', phase: 5,
    coming: ['Check each connection, with a link to the fix'],
  },
];

export const GROUPS: ScreenDef['group'][] = ['Workspace', 'Simulate', 'System'];

export function screenForPath(pathname: string): ScreenDef {
  return SCREENS.find((s) => s.path === pathname) ?? SCREENS[0];
}
