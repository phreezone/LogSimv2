// How the Sources screen groups modules, and which doc page explains each one. Modules
// don't declare a group, so it lives here; a module missing from this list shows under
// "Other", and a test fails so the list gets updated.

/** Not a log source: it has its own screen, Vulnerability scanning. */
export const SCANNER_MODULE = 'Vulnerability Scanner';

/** The modules that are log sources, for every screen that lists or starts sources. */
export const logSources = <T extends { name: string }>(modules: T[]): T[] =>
  modules.filter((m) => m.name !== SCANNER_MODULE);

export const GROUP_ORDER = ['Identity', 'Email & SaaS', 'Network', 'Endpoint & servers', 'Cloud', 'Other'] as const;
export type SourceGroup = (typeof GROUP_ORDER)[number];

interface CatalogEntry {
  group: SourceGroup;
  /** Module page, relative to docs/. */
  doc: string;
}

export const CATALOG: Record<string, CatalogEntry> = {
  'Okta SSO': { group: 'Identity', doc: 'modules/okta.md' },
  'Azure AD Sign-ins': { group: 'Identity', doc: 'modules/microsoft-entra.md' },
  'Azure AD Audit': { group: 'Identity', doc: 'modules/microsoft-entra.md' },
  'Azure AD Identity Protection': { group: 'Identity', doc: 'modules/microsoft-entra.md' },
  'Office 365 Azure AD': { group: 'Identity', doc: 'modules/microsoft-365.md' },
  'Cisco Duo': { group: 'Identity', doc: 'modules/cisco-duo.md' },
  'Proofpoint Email Gateway': { group: 'Email & SaaS', doc: 'modules/proofpoint.md' },
  'Office 365 Exchange Online': { group: 'Email & SaaS', doc: 'modules/microsoft-365.md' },
  'Office 365 SharePoint Online': { group: 'Email & SaaS', doc: 'modules/microsoft-365.md' },
  'Office 365 General': { group: 'Email & SaaS', doc: 'modules/microsoft-365.md' },
  'Office 365 DLP': { group: 'Email & SaaS', doc: 'modules/microsoft-365.md' },
  'Palo Alto Networks NGFW': { group: 'Network', doc: 'modules/panw-ngfw.md' },
  'Palo Alto Networks NGFW Vulnerabilities': { group: 'Network', doc: 'modules/panw-ngfw.md' },
  'Cisco ASA Firewall': { group: 'Network', doc: 'modules/cisco-asa.md' },
  'Cisco Firepower': { group: 'Network', doc: 'modules/cisco-firepower.md' },
  'Check Point Firewall': { group: 'Network', doc: 'modules/checkpoint.md' },
  'Fortinet FortiGate': { group: 'Network', doc: 'modules/fortinet.md' },
  'Zscaler Web Gateway': { group: 'Network', doc: 'modules/zscaler.md' },
  'Infoblox NIOS': { group: 'Network', doc: 'modules/infoblox.md' },
  'Microsoft DNS': { group: 'Network', doc: 'modules/ms-dns.md' },
  'Microsoft DHCP': { group: 'Network', doc: 'modules/ms-dhcp.md' },
  'Windows Event Log': { group: 'Endpoint & servers', doc: 'modules/windows.md' },
  'Linux Auth': { group: 'Endpoint & servers', doc: 'modules/linux-auth.md' },
  'VMware ESXi': { group: 'Endpoint & servers', doc: 'modules/vmware-esxi.md' },
  'Apache httpd': { group: 'Endpoint & servers', doc: 'modules/httpd.md' },
  aws: { group: 'Cloud', doc: 'modules/aws.md' },
  'Google Cloud Compute': { group: 'Cloud', doc: 'modules/gcp.md' },
  'Azure Activity': { group: 'Cloud', doc: 'modules/azure-activity.md' },
};

export function groupOf(name: string): SourceGroup {
  return CATALOG[name]?.group ?? 'Other';
}

export function docOf(name: string): string {
  return CATALOG[name]?.doc ?? (name === SCANNER_MODULE ? 'modules/vuln-scanner.md' : 'using/2-run-modules.md');
}

/** Shown names: the module names, except the one that is all lower case. */
export function displayName(name: string): string {
  return name === 'aws' ? 'AWS CloudTrail' : name;
}
