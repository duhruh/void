import * as fsPromises from 'fs/promises';
import * as os from 'os';
import * as path from 'path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { handleMcpMessage, VOID_MCP_SERVER_NAME } from '../../cli/voidMcp';
import { BrokerPolicyStore } from '../broker/policyStore';
import type { VaultEntry, VaultEntrySummary } from '../core/types';
import {
  buildEnvVoidContent,
  buildSanitizedOnboardingPromptContext,
  buildVoidMcpClientConfig,
  draftBrokerPolicyForEnvKey,
  executeRepoOnboarding,
  isForbiddenEnvFile,
  matchVaultEntries,
  parseEnvTemplateContent,
  previewRepoOnboarding,
  scanRepoForOnboarding,
  validateEnvVoidHandlesOnly,
} from './repoOnboarding';

describe('repoOnboarding workflow', () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await fsPromises.mkdtemp(path.join(os.tmpdir(), 'void-repo-onboard-'));
  });

  afterEach(async () => {
    await fsPromises.rm(tmpDir, { recursive: true, force: true });
    vi.restoreAllMocks();
  });

  describe('Step 1: forbidden .env exclusion & template parsing', () => {
    it('classifies real secret .env files as forbidden and templates as allowed', () => {
      expect(isForbiddenEnvFile('.env')).toBe(true);
      expect(isForbiddenEnvFile('.env.local')).toBe(true);
      expect(isForbiddenEnvFile('.env.production')).toBe(true);
      expect(isForbiddenEnvFile('.env.development')).toBe(true);
      expect(isForbiddenEnvFile('.env.staging')).toBe(true);
      expect(isForbiddenEnvFile('.env.production.local')).toBe(true);
      expect(isForbiddenEnvFile('.env.custom')).toBe(true);

      expect(isForbiddenEnvFile('.env.example')).toBe(false);
      expect(isForbiddenEnvFile('.env.sample')).toBe(false);
      expect(isForbiddenEnvFile('.env.template')).toBe(false);
      expect(isForbiddenEnvFile('.env.void')).toBe(false);
    });

    it('never reads, logs, or includes real .env / .env.local / .env.production / .env.development contents', async () => {
      const secretValues = [
        'SUPER_SECRET_DOTENV_VALUE_9991',
        'SUPER_SECRET_LOCAL_VALUE_9992',
        'SUPER_SECRET_PROD_VALUE_9993',
        'SUPER_SECRET_DEV_VALUE_9994',
      ];
      await fsPromises.writeFile(path.join(tmpDir, '.env'), `OPENAI_API_KEY=${secretValues[0]}\n`);
      await fsPromises.writeFile(path.join(tmpDir, '.env.local'), `STRIPE_SECRET_KEY=${secretValues[1]}\n`);
      await fsPromises.writeFile(path.join(tmpDir, '.env.production'), `DATABASE_URL=${secretValues[2]}\n`);
      await fsPromises.writeFile(path.join(tmpDir, '.env.development'), `JWT_SECRET=${secretValues[3]}\n`);
      await fsPromises.writeFile(
        path.join(tmpDir, '.env.example'),
        [
          '# OpenAI key for assistant',
          'OPENAI_API_KEY=sk-placeholder',
          'export STRIPE_SECRET_KEY="sk_test_replace_me" # billing',
          'JWT_SECRET=',
          'PORT=3000',
        ].join('\n')
      );

      const readFileSpy = vi.fn((filePath: string, encoding: 'utf8') =>
        fsPromises.readFile(filePath, encoding)
      );
      const logger = {
        info: vi.fn(),
        warn: vi.fn(),
        error: vi.fn(),
      };

      const scan = await scanRepoForOnboarding(tmpDir, { logger, readFile: readFileSpy });

      // Assert fs.readFile was NEVER called on any forbidden secret file
      const readPaths = readFileSpy.mock.calls.map(([p]) => path.basename(String(p)));
      expect(readPaths).toEqual(['.env.example']);
      expect(readPaths).not.toContain('.env');
      expect(readPaths).not.toContain('.env.local');
      expect(readPaths).not.toContain('.env.production');
      expect(readPaths).not.toContain('.env.development');

      // Assert excluded filenames are reported without contents
      expect(scan.excludedFiles).toEqual([
        '.env',
        '.env.development',
        '.env.local',
        '.env.production',
      ]);

      // Assert zero secret values leak anywhere in scan result, logs, or AI prompt context
      const promptContext = buildSanitizedOnboardingPromptContext(scan);
      const serialized = JSON.stringify({
        scan,
        promptContext,
        infoCalls: logger.info.mock.calls,
        warnCalls: logger.warn.mock.calls,
        errorCalls: logger.error.mock.calls,
      });
      for (const secret of secretValues) {
        expect(serialized).not.toContain(secret);
      }

      // Assert template variables parsed accurately
      expect(scan.variables.map((v) => v.key)).toEqual([
        'OPENAI_API_KEY',
        'STRIPE_SECRET_KEY',
        'JWT_SECRET',
        'PORT',
      ]);
      expect(scan.variables[0].comment).toBe('OpenAI key for assistant');
      expect(scan.variables[1].comment).toBe('billing');
      expect(scan.variables[2].isLikelySecret).toBe(true);
      expect(scan.variables[3].isLikelySecret).toBe(false);
    });

    it('supports .env.sample and .env.template fallbacks', async () => {
      await fsPromises.writeFile(path.join(tmpDir, '.env.sample'), 'ANTHROPIC_API_KEY=replace\n');
      const sampleScan = await scanRepoForOnboarding(tmpDir);
      expect(sampleScan.templateFile).toBe('.env.sample');
      expect(sampleScan.variables[0].key).toBe('ANTHROPIC_API_KEY');

      await fsPromises.rm(path.join(tmpDir, '.env.sample'));
      await fsPromises.writeFile(path.join(tmpDir, '.env.template'), 'GITHUB_TOKEN=ghp_xxx\n');
      const tplScan = await scanRepoForOnboarding(tmpDir);
      expect(tplScan.templateFile).toBe('.env.template');
      expect(tplScan.variables[0].key).toBe('GITHUB_TOKEN');
    });

    it('refuses a directory containing only real .env with no template file', async () => {
      await fsPromises.writeFile(path.join(tmpDir, '.env'), 'SECRET=do-not-read\n');
      const readFileSpy = vi.fn((filePath: string, encoding: 'utf8') =>
        fsPromises.readFile(filePath, encoding)
      );
      await expect(scanRepoForOnboarding(tmpDir, { readFile: readFileSpy })).rejects.toThrow(/No env template file found/i);
      expect(readFileSpy).not.toHaveBeenCalled();
    });

    it('rejects symlinked .env.example pointing to real .env', async () => {
      const realEnv = path.join(tmpDir, '.env');
      const linkPath = path.join(tmpDir, '.env.example');
      await fsPromises.writeFile(realEnv, 'API_KEY=real-secret\n');
      try {
        await fsPromises.symlink(realEnv, linkPath);
      } catch {
        // Skip symlink assertion on environments without symlink privileges
        return;
      }
      await expect(scanRepoForOnboarding(tmpDir)).rejects.toThrow(/disallowed file/i);
    });

    it('deduplicates keys and ignores invalid lines in parseEnvTemplateContent', () => {
      const parsed = parseEnvTemplateContent(
        [
          '# comment',
          'NOT_A_PAIR',
          '1INVALID=abc',
          'OPENAI_API_KEY=first',
          'OPENAI_API_KEY=second',
          'REDIS_URL=redis://localhost:6379',
        ].join('\n')
      );
      expect(parsed.map((p) => p.key)).toEqual(['OPENAI_API_KEY', 'REDIS_URL']);
      expect(parsed[1].isLikelySecret).toBe(true);
    });
  });

  describe('Step 2: fuzzy/deterministic vault matching', () => {
    const entries: VaultEntrySummary[] = [
      {
        id: 'api/openai-api-key',
        path: 'api/openai-api-key',
        type: 'api_credential',
        tags: [],
        updatedAt: 1,
        brokerable: true,
        vaultId: 'work',
        handle: 'void://work/api/openai-api-key',
      },
      {
        id: 'api/stripe-prod',
        path: 'api/stripe-prod',
        type: 'api_credential',
        tags: [],
        updatedAt: 1,
        brokerable: true,
        vaultId: 'work',
        handle: 'void://work/api/stripe-prod',
      },
      {
        id: 'personal/email',
        path: 'personal/email',
        type: 'login',
        tags: [],
        updatedAt: 1,
        brokerable: false,
        vaultId: 'personal',
        handle: 'void://personal/personal/email',
      },
    ];

    it('matches exact normalized names and relevant token overlaps', () => {
      const openaiMatches = matchVaultEntries('OPENAI_API_KEY', entries);
      expect(openaiMatches[0].handle).toBe('void://work/api/openai-api-key');
      expect(openaiMatches[0].score).toBe(1);

      const stripeMatches = matchVaultEntries('STRIPE_API_KEY', entries);
      expect(stripeMatches[0].handle).toBe('void://work/api/stripe-prod');
      expect(stripeMatches[0].score).toBeGreaterThanOrEqual(0.6);

      expect(matchVaultEntries('UNRELATED_WIDGET_PORT', entries)).toEqual([]);
    });
  });

  describe('Step 3: preview artifacts (.env.void, BrokerPolicy, void-mcp)', () => {
    it('drafts least-privilege BrokerPolicy rules with require_touch: true, allow_raw_read: false, and zero wildcards', () => {
      const openai = draftBrokerPolicyForEnvKey('OPENAI_API_KEY');
      expect(openai.policy.brokerable).toBe(true);
      expect(openai.policy.require_touch).toBe(true);
      expect(openai.policy.allow_raw_read).toBe(false);
      expect(openai.policy.inject_mode).toBe('http_header');
      expect(openai.policy.allowed_hosts).toEqual(['api.openai.com']);
      expect(openai.policy.header_template).toBe('Authorization: Bearer {{secret}}');

      const generic = draftBrokerPolicyForEnvKey('JWT_SECRET');
      expect(generic.policy.brokerable).toBe(true);
      expect(generic.policy.require_touch).toBe(true);
      expect(generic.policy.allow_raw_read).toBe(false);
      expect(generic.policy.inject_mode).toBe('env');
      expect(generic.policy.allowed_hosts).toEqual([]);

      // Rejects wildcard hosts even if caller overrides
      expect(() =>
        draftBrokerPolicyForEnvKey('OPENAI_API_KEY', { allowed_hosts: ['*.openai.com'] })
      ).toThrow(/wildcard/i);
      expect(() =>
        draftBrokerPolicyForEnvKey('OPENAI_API_KEY', { allowed_hosts: ['*'] })
      ).toThrow(/wildcard/i);

      // Forces allow_raw_read to false even if override tries to enable it
      const forced = draftBrokerPolicyForEnvKey('OPENAI_API_KEY', { allow_raw_read: true });
      expect(forced.policy.allow_raw_read).toBe(false);
    });

    it('generates .env.void containing exclusively opaque void:// handles', () => {
      const envVoid = buildEnvVoidContent([
        { key: 'OPENAI_API_KEY', action: 'match_existing', handle: 'void://work/api/openai' },
        { key: 'JWT_SECRET', action: 'generate_new', handle: 'void://work/dev/env/jwt-secret' },
        { key: 'PORT', action: 'skip' },
      ]);

      validateEnvVoidHandlesOnly(envVoid);
      expect(envVoid).toContain('OPENAI_API_KEY=void://work/api/openai');
      expect(envVoid).toContain('JWT_SECRET=void://work/dev/env/jwt-secret');
      expect(envVoid).toContain('# SKIPPED: PORT');

      // Rejects raw secret assignment
      expect(() => validateEnvVoidHandlesOnly('OPENAI_API_KEY=sk-live-12345\n')).toThrow(
        /non-opaque/i
      );
      expect(() =>
        buildEnvVoidContent([
          { key: 'BAD', action: 'match_existing', handle: 'sk-raw-secret' },
        ])
      ).toThrow(/void:\/\//i);
    });

    it('emits valid void-mcp JSON config matching src/cli/voidMcp.ts contract (RFC 0001 #28)', async () => {
      const config = buildVoidMcpClientConfig();
      expect(config).toHaveProperty('mcpServers');
      expect(config.mcpServers[VOID_MCP_SERVER_NAME]).toEqual({
        command: 'void-mcp',
        args: [],
      });

      // Verify initialize response from src/cli/voidMcp.ts agrees on server name
      const initRes = await handleMcpMessage({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {},
      });
      expect(initRes && 'result' in initRes).toBe(true);
      const serverInfo = (initRes as any).result.serverInfo;
      expect(Object.keys(config.mcpServers)).toContain(serverInfo.name);
    });

    it('previewRepoOnboarding writes zero files to disk', async () => {
      const preview = await previewRepoOnboarding({
        dirPath: tmpDir,
        mappings: [
          {
            key: 'OPENAI_API_KEY',
            action: 'match_existing',
            existingHandle: 'void://work/api/openai',
          },
          {
            key: 'JWT_SECRET',
            action: 'generate_new',
            targetVaultId: 'work',
            targetPath: 'dev/jwt-secret',
          },
          {
            key: 'PORT',
            action: 'skip',
          },
        ],
        writeMcpConfig: true,
      });

      const filesAfter = await fsPromises.readdir(tmpDir);
      expect(filesAfter).toEqual([]);
      expect(preview.draftPolicies).toHaveLength(2);
      expect(preview.plannedSecrets).toHaveLength(1);
      expect(preview.envVoidContent).toContain('OPENAI_API_KEY=void://work/api/openai');
      expect(preview.envVoidContent).toContain('JWT_SECRET=void://work/dev/jwt-secret');
      expect(preview.mcpConfig.mcpServers['void-mcp'].command).toBe('void-mcp');
    });
  });

  describe('Step 4: confirmed execution gate & side effects', () => {
    it('fails closed and writes NOTHING when confirmed !== true', async () => {
      const putVaultEntry = vi.fn();
      const setBrokerPolicy = vi.fn();

      await expect(
        executeRepoOnboarding(
          {
            dirPath: tmpDir,
            mappings: [
              {
                key: 'JWT_SECRET',
                action: 'generate_new',
                targetVaultId: 'work',
                targetPath: 'dev/jwt-secret',
              },
            ],
            writeMcpConfig: true,
            confirmed: false,
          },
          { putVaultEntry, setBrokerPolicy }
        )
      ).rejects.toThrow(/confirmation/i);

      expect(putVaultEntry).not.toHaveBeenCalled();
      expect(setBrokerPolicy).not.toHaveBeenCalled();
      expect(await fsPromises.readdir(tmpDir)).toEqual([]);
    });

    it('writes .env.void, stores CSPRNG secrets & BrokerPolicy, and optionally writes .mcp.json ONLY after confirmation', async () => {
      const policyStore = new BrokerPolicyStore({
        filePath: path.join(tmpDir, 'broker-policies.json'),
      });
      const storedEntries: VaultEntry[] = [];
      const fakeGeneratedSecret = 'CSPRNG_GENERATED_SECRET_XYZ_987654321';
      const logger = { info: vi.fn(), warn: vi.fn(), error: vi.fn() };

      const result = await executeRepoOnboarding(
        {
          dirPath: tmpDir,
          mappings: [
            {
              key: 'OPENAI_API_KEY',
              action: 'match_existing',
              existingHandle: 'void://work/api/openai',
            },
            {
              key: 'JWT_SECRET',
              action: 'generate_new',
              targetVaultId: 'work',
              targetPath: 'dev/jwt-secret',
            },
            {
              key: 'PORT',
              action: 'skip',
            },
          ],
          writeMcpConfig: true,
          confirmed: true,
        },
        {
          generatePassword: () => fakeGeneratedSecret,
          putVaultEntry: async (_vaultId, entry) => {
            storedEntries.push(entry);
          },
          setBrokerPolicy: async (handle, policy) => policyStore.setPolicy(handle, policy),
          logger,
        }
      );

      expect(result.ok).toBe(true);
      expect(result.createdSecrets).toEqual(['void://work/dev/jwt-secret']);
      expect(result.policiesSaved).toEqual([
        'void://work/api/openai',
        'void://work/dev/jwt-secret',
      ]);
      expect(result.mcpConfigPath).toBe(path.join(tmpDir, '.mcp.json'));

      // Stored entry received CSPRNG secret
      expect(storedEntries).toHaveLength(1);
      expect(storedEntries[0].secret).toBe(fakeGeneratedSecret);
      expect(storedEntries[0].policy?.allow_raw_read).toBe(false);
      expect(storedEntries[0].policy?.require_touch).toBe(true);

      // Persisted policies verified
      const openaiPolicy = await policyStore.getPolicy('void://work/api/openai');
      expect(openaiPolicy.brokerable).toBe(true);
      expect(openaiPolicy.allowed_hosts).toEqual(['api.openai.com']);
      expect(openaiPolicy.require_touch).toBe(true);
      expect(openaiPolicy.allow_raw_read).toBe(false);

      // .env.void contains ONLY opaque void:// handles (never raw secret!)
      const envVoidContent = await fsPromises.readFile(path.join(tmpDir, '.env.void'), 'utf8');
      validateEnvVoidHandlesOnly(envVoidContent);
      expect(envVoidContent).not.toContain(fakeGeneratedSecret);

      // .mcp.json parses as valid void-mcp config
      const mcpRaw = await fsPromises.readFile(path.join(tmpDir, '.mcp.json'), 'utf8');
      expect(JSON.parse(mcpRaw)).toEqual({
        mcpServers: {
          'void-mcp': {
            command: 'void-mcp',
            args: [],
          },
        },
      });

      // Raw secret never appears in execution receipt or logs
      expect(JSON.stringify(result)).not.toContain(fakeGeneratedSecret);
      expect(JSON.stringify(logger.info.mock.calls)).not.toContain(fakeGeneratedSecret);
    });

    it('rejects writing to forbidden MCP config filenames such as .env', async () => {
      await expect(
        executeRepoOnboarding({
          dirPath: tmpDir,
          mappings: [],
          writeMcpConfig: true,
          mcpConfigFilename: '.env',
          confirmed: true,
        })
      ).rejects.toThrow(/Unsupported MCP config filename/i);
    });
  });
});
