// Every screen in the shell, in sidebar order.

export interface ScreenDef {
  id: string;
  path: string;
  label: string;
  group: 'Workspace' | 'Simulate' | 'System';
  /** Doc page the docs panel shows on this screen, relative to docs/. */
  doc: string;
}

export const SCREENS: ScreenDef[] = [
  { id: 'overview', path: '/', label: 'Overview', group: 'Workspace', doc: 'using/1-dashboard-tour.md' },
  {
    id: 'storyboard', path: '/storyboard', label: 'Storyboard', group: 'Workspace',
    doc: 'using/3-threats-and-scenarios.md',
  },
  {
    id: 'sources', path: '/sources', label: 'Sources', group: 'Workspace',
    doc: 'using/2-run-modules.md',
  },
  {
    id: 'plans', path: '/plans', label: 'Plans & schedule', group: 'Workspace',
    doc: 'using/6-schedule.md',
  },
  {
    id: 'scenarios', path: '/scenarios', label: 'Scenarios', group: 'Simulate',
    doc: 'using/3-threats-and-scenarios.md',
  },
  {
    id: 'baduser', path: '/bad-user', label: 'Bad User', group: 'Simulate',
    doc: 'using/4-bad-user.md',
  },
  {
    id: 'xdr', path: '/xdr-attack', label: 'XDR Attack', group: 'Simulate',
    doc: 'using/7-xdr-attack.md',
  },
  {
    id: 'scanners', path: '/vulnerability-scanning', label: 'Vulnerability scanning', group: 'Simulate',
    doc: 'modules/vuln-scanner.md',
  },
  {
    id: 'health', path: '/health', label: 'Health', group: 'System',
    doc: 'setup/5-check-data-is-flowing.md',
  },
];

export const GROUPS: ScreenDef['group'][] = ['Workspace', 'Simulate', 'System'];

export function screenForPath(pathname: string): ScreenDef {
  return SCREENS.find((s) => s.path === pathname) ?? SCREENS[0];
}
