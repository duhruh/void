import { describe, it, expect } from 'vitest';
import {
  buildEmailMigrationPlan,
  normalizeMigrationTarget,
  sanitizeEntryForEmailMigration,
} from './emailMigration';

describe('emailMigration workflow', () => {
  it('normalizes exact emails and domains and rejects invalid targets', () => {
    expect(normalizeMigrationTarget('Old@Example.COM')).toEqual({
      normalizedTarget: 'old@example.com',
      matchMode: 'email',
    });
    expect(normalizeMigrationTarget('@OldCorp.com')).toEqual({
      normalizedTarget: 'oldcorp.com',
      matchMode: 'domain',
    });
    expect(normalizeMigrationTarget('oldcorp.com')).toEqual({
      normalizedTarget: 'oldcorp.com',
      matchMode: 'domain',
    });
    expect(() => normalizeMigrationTarget('')).toThrow();
    expect(() => normalizeMigrationTarget('not an email')).toThrow();
    expect(() => normalizeMigrationTarget('invalid')).toThrow();
  });

  it('strips secret payloads and never matches inside passwords or private notes', () => {
    const rawEntry = {
      id: 'e1',
      path: 'personal/hobby',
      secret: 'old@deprecated.com-secret-password',
      body: 'contains old@deprecated.com in private body',
      totpUri: 'otpauth://totp/old@deprecated.com?secret=JBSWY3DPEHPK3PXP',
      metadata: {
        username: 'someone@current.com',
        secret_note: 'old@deprecated.com',
        url: 'https://hobby.example.net',
      },
    };

    const sanitized = sanitizeEntryForEmailMigration(rawEntry);
    expect(sanitized).not.toHaveProperty('secret');
    expect(sanitized).not.toHaveProperty('body');
    expect(sanitized).not.toHaveProperty('totpUri');
    expect(sanitized.metadata).not.toHaveProperty('secret_note');

    const plan = buildEmailMigrationPlan([rawEntry], { target: 'old@deprecated.com' });
    expect(plan.totalMatched).toBe(0);
    expect(plan.autoModified).toBe(false);
  });

  it('matches exact emails and orders checklist by blast-radius phase', () => {
    const entries = [
      {
        id: 'hobby',
        path: 'personal/comic-forum',
        type: 'login' as const,
        metadata: { username: 'old@example.com' },
      },
      {
        id: 'slack',
        path: 'work/slack',
        type: 'login' as const,
        metadata: { email: 'old@example.com', url: 'https://app.slack.com' },
      },
      {
        id: 'aws',
        path: 'cloud/aws-prod',
        type: 'api_credential' as const,
        brokerable: true,
        metadata: { login: 'old@example.com', url: 'https://aws.amazon.com' },
      },
      {
        id: 'google',
        path: 'identity/google-primary',
        type: 'login' as const,
        metadata: { username: 'old@example.com', url: 'https://accounts.google.com' },
      },
      {
        id: 'other',
        path: 'identity/apple',
        type: 'login' as const,
        metadata: { username: 'other@example.com' },
      },
    ];

    const plan = buildEmailMigrationPlan(entries, {
      target: 'old@example.com',
      newEmail: 'new@example.org',
      now: 1700000000000,
    });

    expect(plan.autoModified).toBe(false);
    expect(plan.totalEntriesScanned).toBe(5);
    expect(plan.totalMatched).toBe(4);
    expect(plan.newEmail).toBe('new@example.org');
    expect(plan.checklist.map((i) => i.entryId)).toEqual(['google', 'aws', 'slack', 'hobby']);
    expect(plan.phases[0].items.map((i) => i.entryId)).toEqual(['google']);
    expect(plan.phases[1].items.map((i) => i.entryId)).toEqual(['aws']);
    expect(plan.phases[2].items.map((i) => i.entryId)).toEqual(['slack']);
    expect(plan.phases[3].items.map((i) => i.entryId)).toEqual(['hobby']);
    expect(plan.checklist[0].steps.join(' ')).toContain('new@example.org');
    expect(plan.checklist[0].completed).toBe(false);
  });

  it('matches domains including subdomains without false-positive suffix matches', () => {
    const entries = [
      { id: '1', path: 'corp/sso', metadata: { username: 'alice@oldcorp.com' } },
      { id: '2', path: 'corp/sub', metadata: { email: 'alice@eng.oldcorp.com' } },
      { id: '3', path: 'other/fake', metadata: { username: 'alice@notoldcorp.com' } },
    ];

    const plan = buildEmailMigrationPlan(entries, { target: '@oldcorp.com' });
    expect(plan.matchMode).toBe('domain');
    expect(plan.checklist.map((i) => i.entryId).sort()).toEqual(['1', '2']);
  });
});
