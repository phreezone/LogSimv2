import { describe, expect, it } from 'vitest';
import { CATALOG, groupOf } from '../screens/sources/catalog';
import { levelNote } from '../screens/sources/levels';

// The module names LogSim had when this was written (GET /api/v1/modules). A new module
// lands in "Other" until it is added to CATALOG; this list reminds us to do that.
const MODULES = [
  'aws', 'Azure Activity', 'Azure AD Audit', 'Azure AD Identity Protection', 'Azure AD Sign-ins',
  'Check Point Firewall', 'Cisco ASA Firewall', 'Cisco Duo', 'Cisco Firepower', 'Fortinet FortiGate',
  'Google Cloud Compute', 'Apache httpd', 'Infoblox NIOS', 'Linux Auth', 'Microsoft DHCP', 'Microsoft DNS',
  'Office 365 Azure AD', 'Office 365 DLP', 'Office 365 Exchange Online', 'Office 365 General',
  'Office 365 SharePoint Online', 'Okta SSO', 'Palo Alto Networks NGFW',
  'Palo Alto Networks NGFW Vulnerabilities', 'Proofpoint Email Gateway', 'VMware ESXi',
  'Vulnerability Scanner',
  'Windows Event Log', 'Zscaler Web Gateway',
];

describe('source catalog', () => {
  it('puts every known module in a group', () => {
    expect(MODULES.filter((n) => groupOf(n) === 'Other')).toEqual([]);
    expect(Object.keys(CATALOG).sort()).toEqual([...MODULES].sort());
  });

  it('points every module at a module doc page', () => {
    for (const entry of Object.values(CATALOG)) expect(entry.doc).toMatch(/^modules\/[a-z0-9-]+\.md$/);
  });
});

describe('levelNote', () => {
  const perDay = { Realistic: 48, Elevated: 144, High: 480, Extreme: 1440 };
  it('describes the tenant-wide cadence', () => {
    expect(levelNote('Realistic', perDay)).toBe('about 1 every 30m across all sources');
    expect(levelNote('Extreme', perDay)).toBe('about 1 every 1m across all sources');
    expect(levelNote('Benign Traffic Only', perDay)).toBe('no threats');
    expect(levelNote('Insane', perDay)).toBe('threats nonstop');
    expect(levelNote('Realistic', null)).toBe('');
  });
});
