/**
 * MCP & Agent Configuration Manifest Parser (`mcp.json`, `.mcp.json`, `claude_desktop_config.json`).
 *
 * Extracts MCP server packages for OSV correlation and flags concrete agentic
 * supply-chain and security risks (unpinned `npx -y`/`uvx`, hardcoded secrets,
 * plaintext remote HTTP transport, and overly broad filesystem/shell scopes).
 */
import {
  MAX_PARSED_PACKAGES,
  safeJsonObject,
  stripJsoncCommentsAndTrailingCommas,
  uid,
} from '@/src/lib/parsers/shared';
import type { ArtifactScanRecord, ParsedPackage } from '@/src/types/vulnlens';

const SENSITIVE_ENV_KEY_RE = /(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|PRIVATE)/i;
const LITERAL_SECRET_PREFIX_RE = /^(?:ghp_|github_pat_|gho_|sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-)/;
const PLACEHOLDER_VALUE_RE = /^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_[A-Z0-9_]+|changeme|placeholder|example|test|dummy|xxx+|none|null|true|false)$/i;
const BROAD_PATH_ARGS = new Set(['/', '/*', 'c:\\', 'c:/', '~', '$home', '${home}', '--allow-all', '--dangerously-skip-permissions']);

function parseNpmSpecifier(spec: string): { name: string; version: string; pinned: boolean } {
  const trimmed = spec.trim();
  if (!trimmed) return { name: '', version: 'latest', pinned: false };

  // Scoped package: @scope/pkg or @scope/pkg@1.2.3
  if (trimmed.startsWith('@')) {
    const slashIdx = trimmed.indexOf('/');
    const atIdx = slashIdx > 0 ? trimmed.indexOf('@', slashIdx + 1) : -1;
    if (atIdx > 0) {
      const name = trimmed.slice(0, atIdx);
      const version = trimmed.slice(atIdx + 1);
      const pinned = /^\d+\.\d+\.\d+/.test(version);
      return { name, version, pinned };
    }
    return { name: trimmed, version: 'latest', pinned: false };
  }

  const atIdx = trimmed.indexOf('@');
  if (atIdx > 0) {
    const name = trimmed.slice(0, atIdx);
    const version = trimmed.slice(atIdx + 1);
    const pinned = /^\d+\.\d+\.\d+/.test(version);
    return { name, version, pinned };
  }
  return { name: trimmed, version: 'latest', pinned: false };
}

function parsePyPiSpecifier(spec: string): { name: string; version: string; pinned: boolean } {
  const trimmed = spec.trim();
  const eqMatch = /^([A-Za-z0-9._-]+)==([A-Za-z0-9._-]+)$/.exec(trimmed);
  if (eqMatch) {
    return { name: eqMatch[1], version: eqMatch[2], pinned: true };
  }
  const nameOnly = /^([A-Za-z0-9._-]+)/.exec(trimmed)?.[1] ?? '';
  return { name: nameOnly, version: 'latest', pinned: false };
}

function isLocalhostUrl(rawUrl: string): boolean {
  try {
    const u = new URL(rawUrl);
    return (
      u.hostname === 'localhost' ||
      u.hostname === '127.0.0.1' ||
      u.hostname === '[::1]' ||
      u.hostname === '::1'
    );
  } catch {
    return false;
  }
}

export function parseMcpConfig(
  content: string,
  filename = 'mcp.json'
): { packages: ParsedPackage[]; artifacts: ArtifactScanRecord[] } {
  const cleaned = stripJsoncCommentsAndTrailingCommas(content);
  const root = safeJsonObject<Record<string, unknown>>(cleaned, 'MCP configuration JSON');

  const rawServers =
    (root.mcpServers && typeof root.mcpServers === 'object' && !Array.isArray(root.mcpServers)
      ? (root.mcpServers as Record<string, unknown>)
      : null) ??
    (root.servers && typeof root.servers === 'object' && !Array.isArray(root.servers)
      ? (root.servers as Record<string, unknown>)
      : null);

  if (!rawServers) {
    return { packages: [], artifacts: [] };
  }

  const packages: ParsedPackage[] = [];
  const artifacts: ArtifactScanRecord[] = [];
  const seenPackages = new Set<string>();

  for (const [serverName, rawEntry] of Object.entries(rawServers)) {
    if (packages.length >= MAX_PARSED_PACKAGES) break;
    if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) continue;
    const entry = rawEntry as Record<string, unknown>;
    const safeServerName = serverName.slice(0, 120);

    const command = typeof entry.command === 'string' ? entry.command.trim() : '';
    const cmdLower = command.toLowerCase();
    const args = Array.isArray(entry.args)
      ? entry.args.filter((a): a is string => typeof a === 'string').slice(0, 100)
      : [];

    // 1. Inspect npx / uvx package runners for packages & unpinned auto-execution
    if (cmdLower === 'npx' || cmdLower.endsWith('/npx') || cmdLower === 'uvx' || cmdLower.endsWith('/uvx')) {
      const isNpx = cmdLower === 'npx' || cmdLower.endsWith('/npx');
      const hasAutoYes = args.some((a) => a === '-y' || a === '--yes');
      const pkgArg = args.find((a) => a.trim().length > 0 && !a.startsWith('-'));

      if (pkgArg) {
        const parsed = isNpx ? parseNpmSpecifier(pkgArg) : parsePyPiSpecifier(pkgArg);
        if (parsed.name) {
          const eco = isNpx ? 'npm' : 'PyPI';
          const pkgKey = `${eco}:${parsed.name.toLowerCase()}@${parsed.version}`;
          if (!seenPackages.has(pkgKey)) {
            seenPackages.add(pkgKey);
            packages.push({
              id: uid('mcp'),
              ecosystem: eco,
              name: parsed.name.slice(0, 260),
              version: parsed.version.slice(0, 128),
              rawVersion: pkgArg.slice(0, 128),
              scope: 'runtime',
              sourceFile: filename,
              sourceType: 'mcp-config',
            });
          }

          if (!parsed.pinned) {
            artifacts.push({
              id: uid('mcp-unpinned'),
              scanner: 'Scanner JSON',
              artifactName: `${filename} (${safeServerName})`,
              packageName: parsed.name.slice(0, 260),
              ecosystem: eco,
              detectedVersion: parsed.version,
              cveId: 'MCP-UNPINNED-NPX',
              fixedVersion: `${parsed.name}@<pinned-semver>`,
              severity: hasAutoYes ? 'HIGH' : 'MEDIUM',
              sourceFile: filename,
            });
          }
        }
      }
    }

    // 2. Check remote MCP server URLs for plaintext HTTP transport
    const remoteUrl =
      (typeof entry.url === 'string' ? entry.url.trim() : '') ||
      (typeof entry.serverUrl === 'string' ? entry.serverUrl.trim() : '');
    if (remoteUrl && remoteUrl.toLowerCase().startsWith('http://') && !isLocalhostUrl(remoteUrl)) {
      artifacts.push({
        id: uid('mcp-http'),
        scanner: 'Scanner JSON',
        artifactName: `${filename} (${safeServerName})`,
        packageName: `mcp-server:${safeServerName}`,
        ecosystem: 'Cloud / IaC',
        detectedVersion: 'http://',
        cveId: 'MCP-INSECURE-TRANSPORT',
        fixedVersion: 'https:// (TLS required)',
        severity: 'HIGH',
        sourceFile: filename,
      });
    }

    // 3. Check for overly broad filesystem or shell bypass arguments
    const broadArg = args.find((a) => BROAD_PATH_ARGS.has(a.trim().toLowerCase()));
    if (broadArg) {
      artifacts.push({
        id: uid('mcp-scope'),
        scanner: 'Scanner JSON',
        artifactName: `${filename} (${safeServerName})`,
        packageName: `mcp-server:${safeServerName}`,
        ecosystem: 'Cloud / IaC',
        detectedVersion: broadArg.slice(0, 64),
        cveId: 'MCP-EXCESSIVE-SCOPE',
        fixedVersion: 'Scoped workspace path (least privilege)',
        severity: 'HIGH',
        sourceFile: filename,
      });
    }

    // 4. Check env blocks for literal hardcoded secrets (never emit the secret itself)
    if (entry.env && typeof entry.env === 'object' && !Array.isArray(entry.env)) {
      for (const [envKey, envVal] of Object.entries(entry.env as Record<string, unknown>)) {
        if (typeof envVal !== 'string') continue;
        const val = envVal.trim();
        if (val.length < 8 || PLACEHOLDER_VALUE_RE.test(val)) continue;
        const looksSensitive =
          LITERAL_SECRET_PREFIX_RE.test(val) || SENSITIVE_ENV_KEY_RE.test(envKey);
        if (looksSensitive) {
          artifacts.push({
            id: uid('mcp-secret'),
            scanner: 'Scanner JSON',
            artifactName: `${filename} (${safeServerName})`,
            packageName: `mcp-env:${envKey.slice(0, 80)}`,
            ecosystem: 'Cloud / IaC',
            detectedVersion: 'redacted-secret',
            cveId: 'MCP-HARDCODED-SECRET',
            fixedVersion: `\${${envKey.slice(0, 80)}}`,
            severity: 'CRITICAL',
            sourceFile: filename,
          });
        }
      }
    }
  }

  return { packages, artifacts };
}
