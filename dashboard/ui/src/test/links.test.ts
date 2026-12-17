import { describe, expect, it } from 'vitest';
import { resolveDocLink } from '../docs/links';

describe('resolveDocLink', () => {
  const here = 'using/2-run-modules.md';

  it('resolves a sibling page', () => {
    expect(resolveDocLink(here, '6-schedule.md')).toEqual({ kind: 'doc', path: 'using/6-schedule.md' });
  });

  it('resolves a page in another folder, keeping the anchor', () => {
    expect(resolveDocLink(here, '../modules/okta.md#setup')).toEqual({
      kind: 'doc', path: 'modules/okta.md', anchor: 'setup',
    });
  });

  it('refuses links that leave docs/', () => {
    expect(resolveDocLink(here, '../../README.md')).toEqual({ kind: 'none' });
  });

  it('keeps external links and anchors apart', () => {
    expect(resolveDocLink(here, 'https://example.com/x')).toEqual({ kind: 'external', href: 'https://example.com/x' });
    expect(resolveDocLink(here, '#start')).toEqual({ kind: 'anchor', anchor: 'start' });
    expect(resolveDocLink(here, undefined)).toEqual({ kind: 'none' });
  });
});
