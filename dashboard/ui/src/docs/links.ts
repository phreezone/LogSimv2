// Links inside a doc page are relative to that page, e.g. "../modules/okta.md#setup".
// Doc paths are relative to docs/, so they resolve to "modules/okta.md".

export type DocLink =
  | { kind: 'doc'; path: string; anchor?: string }
  | { kind: 'anchor'; anchor: string }
  | { kind: 'external'; href: string }
  | { kind: 'none' };

export function resolveDocLink(currentPath: string, href: string | undefined): DocLink {
  if (!href) return { kind: 'none' };
  if (href.startsWith('#')) return { kind: 'anchor', anchor: href.slice(1) };
  if (/^[a-z][a-z0-9+.-]*:/i.test(href) || href.startsWith('//')) {
    return { kind: 'external', href };
  }
  const [target, anchor] = href.split('#', 2);
  const parts = target.startsWith('/') ? [] : currentPath.split('/').slice(0, -1);
  for (const seg of target.split('/')) {
    if (!seg || seg === '.') continue;
    if (seg === '..') {
      if (!parts.length) return { kind: 'none' }; // points outside docs/
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  if (!parts.length) return { kind: 'none' };
  return { kind: 'doc', path: parts.join('/'), ...(anchor ? { anchor } : {}) };
}
