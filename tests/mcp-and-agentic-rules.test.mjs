import assert from 'node:assert/strict';
import test from 'node:test';

import { parseSingleDocument } from '@/src/lib/document-service';
import { isSupportedManifestPath } from '@/src/lib/github-scanner';
import { detectSourceFileType, parseMcpConfig } from '@/src/lib/parsers';
import { findMatchingRule, SECURE_CODING_RULES } from '@/src/rules';

test('OWASP Agentic AI rule pack is registered and matches MCP / agentic findings', () => {
  const agenticRules = SECURE_CODING_RULES.filter((r) => r.language === 'agentic-ai');
  assert.ok(agenticRules.length >= 6, `Expected >= 6 agentic-ai rules, got ${agenticRules.length}`);

  const unpinnedRule = findMatchingRule({ cveId: 'MCP-UNPINNED-NPX' });
  assert.equal(unpinnedRule?.id, 'agentic-unpinned-mcp-server');

  const secretRule = findMatchingRule({ cveId: 'MCP-HARDCODED-SECRET' });
  assert.equal(secretRule?.id, 'agentic-mcp-hardcoded-secret');

  const scopeRule = findMatchingRule({ cveId: 'MCP-EXCESSIVE-SCOPE' });
  assert.equal(scopeRule?.id, 'agentic-missing-hitl-approval');
});

test('parseMcpConfig extracts MCP packages and flags unpinned npx/uvx, hardcoded secrets (redacted), plaintext HTTP, and broad scopes', () => {
  const unsafeMcp = JSON.stringify({
    mcpServers: {
      filesystem: {
        command: 'npx',
        args: ['-y', '@modelcontextprotocol/server-filesystem', '/'],
      },
      github: {
        command: 'npx',
        args: ['@modelcontextprotocol/server-github@2025.3.28'],
        env: {
          GITHUB_PERSONAL_ACCESS_TOKEN: 'ghp_superSecretLiveTokenValue123456',
          SAFE_PLACEHOLDER: '${OPENAI_API_KEY}',
        },
      },
      remoteInsecure: {
        url: 'http://mcp.internal.example.com/sse',
      },
      remoteLocalOk: {
        url: 'http://127.0.0.1:8787/sse',
      },
      pythonTool: {
        command: 'uvx',
        args: ['mcp-server-git'],
      },
    },
  });

  assert.equal(detectSourceFileType('mcp.json', unsafeMcp), 'mcp-config');
  assert.equal(detectSourceFileType('custom-agent.json', unsafeMcp), 'mcp-config');
  assert.equal(isSupportedManifestPath('.mcp.json'), true);
  assert.equal(isSupportedManifestPath('config/claude_desktop_config.json'), true);

  const res = parseSingleDocument('mcp.json', unsafeMcp);
  assert.equal(res.ok, true);
  if (!res.ok) return;

  const pkgNames = res.value.packages.map((p) => `${p.ecosystem}:${p.name}@${p.version}`);
  assert.ok(pkgNames.includes('npm:@modelcontextprotocol/server-filesystem@latest'));
  assert.ok(pkgNames.includes('npm:@modelcontextprotocol/server-github@2025.3.28'));
  assert.ok(pkgNames.includes('PyPI:mcp-server-git@latest'));

  const cves = res.value.artifacts.map((a) => a.cveId);
  assert.ok(cves.includes('MCP-UNPINNED-NPX'));
  assert.ok(cves.includes('MCP-EXCESSIVE-SCOPE'));
  assert.ok(cves.includes('MCP-HARDCODED-SECRET'));
  assert.ok(cves.includes('MCP-INSECURE-TRANSPORT'));

  // Secret value must NEVER leak into finding output
  const serialized = JSON.stringify(res.value.artifacts);
  assert.equal(serialized.includes('ghp_superSecretLiveTokenValue123456'), false);
  // Placeholder ${OPENAI_API_KEY} and localhost HTTP must NOT trigger false positives
  assert.equal(serialized.includes('SAFE_PLACEHOLDER'), false);
  assert.equal(serialized.includes('remoteLocalOk'), false);
});

test('parseMcpConfig produces zero security findings on hardened pinned MCP configuration', () => {
  const safeMcp = JSON.stringify({
    mcpServers: {
      filesystem: {
        command: 'npx',
        args: ['--no-install', '@modelcontextprotocol/server-filesystem@2025.3.28', './workspace'],
      },
      remoteSecure: {
        url: 'https://mcp.example.com/sse',
        env: {
          API_TOKEN: '${MCP_API_TOKEN}',
        },
      },
    },
  });

  const { packages, artifacts } = parseMcpConfig(safeMcp, '.mcp.json');
  assert.equal(packages.length, 1);
  assert.equal(packages[0].version, '2025.3.28');
  assert.deepEqual(artifacts, []);
});
