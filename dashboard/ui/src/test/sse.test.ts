import { describe, expect, it } from 'vitest';
import { SseParser } from '../api/sse';

describe('SseParser', () => {
  it('reads a frame split across chunks', () => {
    const p = new SseParser();
    expect(p.push('retry: 3000\n\nevent: met')).toEqual([]);
    expect(p.push('rics\ndata: {"a":1}\n')).toEqual([]);
    expect(p.push('\n')).toEqual([{ event: 'metrics', data: '{"a":1}' }]);
  });

  it('reads several frames in one chunk and skips comments', () => {
    const p = new SseParser();
    const out = p.push(': ping\n\nevent: metrics\ndata: 1\n\ndata: 2\ndata: 3\n\n');
    expect(out).toEqual([
      { event: 'metrics', data: '1' },
      { event: 'message', data: '2\n3' },
    ]);
  });

  it('accepts CRLF line endings', () => {
    expect(new SseParser().push('event: metrics\r\ndata: x\r\n\r\n')).toEqual([{ event: 'metrics', data: 'x' }]);
  });
});
