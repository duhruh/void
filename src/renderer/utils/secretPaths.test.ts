import { describe, it, expect } from 'vitest';
import {
  normalizeSecretPath,
  splitSecretPath,
  joinSecretPath,
  extractAllDirectories,
  resolveFullFolderPath,
  toRelativeFolderPath,
  validateSecretPath,
  planFolderMove,
  planSecretsMoveToDirectory,
  getAncestorFolders,
  getParentFolders,
  filterVisibleFolders,
} from './secretPaths';

describe('secretPaths utilities', () => {
  const sampleSecrets = [
    'personal/banking/chase',
    'personal/banking/amex',
    'personal/entertainment/netflix',
    'work/infra/aws-root',
    'work/infra/nested/gcp',
    'top-level-secret',
  ];

  describe('normalizeSecretPath', () => {
    it('normalizes slashes, backslashes, and outer whitespace', () => {
      expect(normalizeSecretPath('  /personal\\banking//chase/  ')).toBe('personal/banking/chase');
      expect(normalizeSecretPath('///')).toBe('');
      expect(normalizeSecretPath('foo/bar')).toBe('foo/bar');
    });
  });

  describe('splitSecretPath & joinSecretPath', () => {
    it('splits nested and root paths', () => {
      expect(splitSecretPath('personal/banking/chase')).toEqual({
        directory: 'personal/banking',
        name: 'chase',
      });
      expect(splitSecretPath('top-level-secret')).toEqual({
        directory: '',
        name: 'top-level-secret',
      });
    });

    it('joins directory and name cleanly', () => {
      expect(joinSecretPath('personal/banking/', '/chase')).toBe('personal/banking/chase');
      expect(joinSecretPath('', 'chase')).toBe('chase');
      expect(joinSecretPath('personal', '')).toBe('personal');
    });
  });

  describe('extractAllDirectories', () => {
    it('extracts sorted unique ancestor directories', () => {
      expect(extractAllDirectories(sampleSecrets)).toEqual([
        'personal',
        'personal/banking',
        'personal/entertainment',
        'work',
        'work/infra',
        'work/infra/nested',
      ]);
    });
  });

  describe('resolveFullFolderPath & toRelativeFolderPath', () => {
    it('maps folders across all, root, and sub-mount stores', () => {
      expect(resolveFullFolderPath('root', 'all')).toBe('');
      expect(resolveFullFolderPath('personal/banking', 'all')).toBe('personal/banking');
      expect(resolveFullFolderPath('root', 'work')).toBe('work');
      expect(resolveFullFolderPath('infra/nested', 'work')).toBe('work/infra/nested');

      expect(toRelativeFolderPath('', 'all')).toBe('root');
      expect(toRelativeFolderPath('personal/banking', 'root')).toBe('personal/banking');
      expect(toRelativeFolderPath('work', 'work')).toBe('root');
      expect(toRelativeFolderPath('work/infra/nested', 'work')).toBe('infra/nested');
      expect(toRelativeFolderPath('personal/banking', 'work')).toBeNull();
    });
  });

  describe('validateSecretPath', () => {
    it('rejects empty path and invalid segments', () => {
      expect(validateSecretPath('', sampleSecrets).valid).toBe(false);
      expect(validateSecretPath('personal/../work/a', sampleSecrets).valid).toBe(false);
      expect(validateSecretPath('personal/./a', sampleSecrets).valid).toBe(false);
      expect(validateSecretPath('personal/ \t /a', sampleSecrets).valid).toBe(false);
    });

    it('rejects identical source path', () => {
      const res = validateSecretPath('personal/banking/chase', sampleSecrets, {
        sourcePath: 'personal/banking/chase',
      });
      expect(res.valid).toBe(false);
      expect(res.error).toMatch(/same as the current/i);
    });

    it('rejects directory collision and ancestor-is-secret collision', () => {
      const dirRes = validateSecretPath('personal/banking', sampleSecrets, {
        sourcePath: 'top-level-secret',
      });
      expect(dirRes.valid).toBe(false);
      expect(dirRes.error).toMatch(/directory already exists/i);

      const ancRes = validateSecretPath('top-level-secret/child', sampleSecrets, {
        sourcePath: 'personal/banking/chase',
      });
      expect(ancRes.valid).toBe(false);
      expect(ancRes.error).toMatch(/inside existing secret/i);
    });

    it('detects overwrite and new directory creation', () => {
      const overwriteRes = validateSecretPath('personal/banking/amex', sampleSecrets, {
        sourcePath: 'personal/banking/chase',
      });
      expect(overwriteRes.valid).toBe(true);
      expect(overwriteRes.willOverwrite).toBe(true);
      expect(overwriteRes.warning).toBeDefined();
      expect(overwriteRes.createsNewDirectory).toBe(false);

      const newDirRes = validateSecretPath('finance/cards/chase', sampleSecrets, {
        sourcePath: 'personal/banking/chase',
      });
      expect(newDirRes.valid).toBe(true);
      expect(newDirRes.willOverwrite).toBe(false);
      expect(newDirRes.createsNewDirectory).toBe(true);
    });
  });

  describe('planFolderMove', () => {
    it('plans rename preserving nested secrets and flags new directory', () => {
      const plan = planFolderMove('work/infra', 'ops/cloud', sampleSecrets);
      expect(plan.valid).toBe(true);
      expect(plan.createsNewDirectory).toBe(true);
      expect(plan.conflicts).toEqual([]);
      expect(plan.moves).toEqual([
        { from: 'work/infra/aws-root', to: 'ops/cloud/aws-root' },
        { from: 'work/infra/nested/gcp', to: 'ops/cloud/nested/gcp' },
      ]);
    });

    it('rejects moving folder into itself or a subfolder', () => {
      expect(planFolderMove('work/infra', 'work/infra', sampleSecrets).valid).toBe(false);
      expect(planFolderMove('work/infra', 'work/infra/sub', sampleSecrets).valid).toBe(false);
    });

    it('detects overwrite conflicts when merging into existing folder', () => {
      const secretsWithConflict = [...sampleSecrets, 'finance/chase'];
      const plan = planFolderMove('personal/banking', 'finance', secretsWithConflict);
      expect(plan.valid).toBe(true);
      expect(plan.conflicts).toEqual(['finance/chase']);
      expect(plan.createsNewDirectory).toBe(false);
    });
  });

  describe('planSecretsMoveToDirectory', () => {
    it('plans bulk move to a new directory and to root', () => {
      const plan = planSecretsMoveToDirectory(
        ['personal/banking/chase', 'work/infra/aws-root'],
        'archive/2026',
        sampleSecrets
      );
      expect(plan.valid).toBe(true);
      expect(plan.createsNewDirectory).toBe(true);
      expect(plan.moves).toEqual([
        { from: 'personal/banking/chase', to: 'archive/2026/chase' },
        { from: 'work/infra/aws-root', to: 'archive/2026/aws-root' },
      ]);

      const rootPlan = planSecretsMoveToDirectory(['personal/banking/chase'], '', sampleSecrets);
      expect(rootPlan.valid).toBe(true);
      expect(rootPlan.moves).toEqual([{ from: 'personal/banking/chase', to: 'chase' }]);
    });

    it('filters no-ops and rejects duplicate basenames', () => {
      const noopPlan = planSecretsMoveToDirectory(
        ['personal/banking/chase'],
        'personal/banking',
        sampleSecrets
      );
      expect(noopPlan.valid).toBe(false);
      expect(noopPlan.error).toMatch(/already in that directory/i);

      const dupPlan = planSecretsMoveToDirectory(
        ['personal/login', 'work/login'],
        'shared',
        ['personal/login', 'work/login']
      );
      expect(dupPlan.valid).toBe(false);
      expect(dupPlan.error).toMatch(/share the same name/i);
    });

    it('detects overwrite conflicts with remaining secrets', () => {
      const plan = planSecretsMoveToDirectory(
        ['work/chase'],
        'personal/banking',
        [...sampleSecrets, 'work/chase']
      );
      expect(plan.valid).toBe(true);
      expect(plan.conflicts).toEqual(['personal/banking/chase']);
    });
  });

  describe('folder tree collapse helpers', () => {
    const folders = [
      'personal',
      'personal/banking',
      'personal/banking/cards',
      'personal/entertainment',
      'work',
      'work/infra',
      'standalone',
    ];

    it('getAncestorFolders returns ordered proper ancestors', () => {
      expect(getAncestorFolders('personal/banking/cards')).toEqual([
        'personal',
        'personal/banking',
      ]);
      expect(getAncestorFolders('personal')).toEqual([]);
      expect(getAncestorFolders('')).toEqual([]);
    });

    it('getParentFolders identifies only folders with descendant folders', () => {
      const parents = getParentFolders(folders);
      expect(Array.from(parents).sort()).toEqual([
        'personal',
        'personal/banking',
        'work',
      ]);
      expect(parents.has('standalone')).toBe(false);
      expect(parents.has('personal/entertainment')).toBe(false);
      expect(parents.has('personal/banking/cards')).toBe(false);
    });

    it('filterVisibleFolders hides descendants of collapsed folders and reveals on search', () => {
      const collapsed = new Set(['personal']);
      expect(filterVisibleFolders(folders, collapsed, '')).toEqual([
        'personal',
        'work',
        'work/infra',
        'standalone',
      ]);

      // Collapsing a nested parent hides only its deeper children
      const nestedCollapsed = new Set(['personal/banking']);
      expect(filterVisibleFolders(folders, nestedCollapsed, '')).toEqual([
        'personal',
        'personal/banking',
        'personal/entertainment',
        'work',
        'work/infra',
        'standalone',
      ]);

      // Active search reveals matches inside collapsed branches
      expect(filterVisibleFolders(folders, collapsed, 'card')).toEqual([
        'personal/banking/cards',
      ]);
    });
  });
});
