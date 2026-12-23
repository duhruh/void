import { EventEmitter } from 'events';
import { describe, it, expect, vi, beforeEach } from 'vitest';

const mockSpawn = vi.hoisted(() => vi.fn());

vi.mock('child_process', () => ({
  spawn: mockSpawn,
  default: { spawn: mockSpawn },
}));

import { executeGopassBinary, listMounts } from '../gopass';

describe('gopass CLI regression checks (H13/H14)', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('preserves hyphens in mount aliases and paths during listMounts', async () => {
    mockSpawn.mockImplementation((_bin: string, args: string[]) => {
      const child = new EventEmitter() as any;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      child.stdin = Object.assign(new EventEmitter(), { write: vi.fn(), end: vi.fn() });

      queueMicrotask(() => {
        if (args[0] === 'config') {
          child.stdout.emit('data', Buffer.from('mounts.path = /home/me/pw-store\n'));
        } else if (args[0] === 'mounts') {
          child.stdout.emit(
            'data',
            Buffer.from(
              'gopass\n' +
                '├── my-work (/home/me/work-store)\n' +
                '└── team-sec (/opt/team-pass-store)\n'
            )
          );
        }
        child.emit('close', 0);
      });
      return child;
    });

    const mounts = await listMounts();
    expect(mounts).toEqual([
      { alias: 'root', path: '/home/me/pw-store', isRoot: true },
      { alias: 'my-work', path: '/home/me/work-store', isRoot: false },
      { alias: 'team-sec', path: '/opt/team-pass-store', isRoot: false },
    ]);
  });

  it('swallows stdin EPIPE and decodes multi-byte UTF-8 stderr in executeGopassBinary', async () => {
    const utf8Err = Buffer.from('échec 💥 gopass', 'utf8');
    const splitAt = 1; // split inside 2-byte 'é'

    mockSpawn.mockImplementation(() => {
      const child = new EventEmitter() as any;
      child.stdout = new EventEmitter();
      child.stderr = new EventEmitter();
      const stdin = new EventEmitter() as any;
      stdin.write = vi.fn(() => {
        stdin.emit('error', Object.assign(new Error('write EPIPE'), { code: 'EPIPE' }));
      });
      stdin.end = vi.fn();
      child.stdin = stdin;

      queueMicrotask(() => {
        child.stderr.emit('data', utf8Err.subarray(0, splitAt));
        child.stderr.emit('data', utf8Err.subarray(splitAt));
        child.emit('close', 1);
      });
      return child;
    });

    await expect(
      executeGopassBinary(['insert', '--force', 'x'], Buffer.from('payload'))
    ).rejects.toThrow('gopass exited with code 1. Error: échec 💥 gopass');
  });
});
