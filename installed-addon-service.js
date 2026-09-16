const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const { resolveWithin, validateHttpUrl } = require('./security');

const REMOTE_CACHE_MS = 30 * 60 * 1000;

function rootKey(windowerPath) {
  const normalized = process.platform === 'win32' ? path.resolve(windowerPath).toLowerCase() : path.resolve(windowerPath);
  return crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 20);
}

function installKey(windowerPath, folderName) {
  return `${rootKey(windowerPath)}:${folderName.toLowerCase()}`;
}

function normalizeDownloadUrl(value) {
  try {
    const url = new URL(value);
    url.search = '';
    url.hash = '';
    return url.href;
  } catch { return value || ''; }
}

function parseSourceRef(downloadUrl) {
  try {
    const url = new URL(downloadUrl);
    const match = url.pathname.match(/\/(?:archive\/refs|zip\/refs)\/(heads|tags)\/([^/]+?)(?:\.zip)?$/i);
    if (!match) return null;
    return { type: match[1].toLowerCase() === 'tags' ? 'tag' : 'branch', name: decodeURIComponent(match[2]) };
  } catch { return null; }
}

function parseGitHubRepository(repositoryUrl) {
  if (!repositoryUrl) return null;
  try {
    const url = validateHttpUrl(repositoryUrl, { hosts: ['github.com', 'www.github.com'] });
    const [owner, rawRepo] = url.pathname.split('/').filter(Boolean);
    const repo = rawRepo?.replace(/\.git$/i, '');
    if (!owner || !repo || !/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;
    return { owner, repo };
  } catch { return null; }
}

async function fetchGitHubRevision(repositoryUrl, sourceRef, fetchImpl = fetch) {
  const repository = parseGitHubRepository(repositoryUrl);
  if (!repository) return null;
  const ref = sourceRef?.name || 'HEAD';
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 10_000);
  try {
    const response = await fetchImpl(
      `https://api.github.com/repos/${repository.owner}/${repository.repo}/commits/${encodeURIComponent(ref)}`,
      { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'FFXI-Addon-HUB' }, signal: controller.signal }
    );
    if (!response.ok) return null;
    const data = await response.json();
    return typeof data.sha === 'string' ? data.sha : null;
  } catch { return null; }
  finally { clearTimeout(timer); }
}

async function hashFile(filePath) {
  const contents = await fsp.readFile(filePath);
  return crypto.createHash('sha256').update(contents).digest('hex');
}

class InstalledAddonService {
  constructor(manifestPath, { revisionFetcher = fetchGitHubRevision, now = () => Date.now() } = {}) {
    this.manifestPath = manifestPath;
    this.revisionFetcher = revisionFetcher;
    this.now = now;
  }

  load() {
    try {
      const parsed = JSON.parse(fs.readFileSync(this.manifestPath, 'utf8'));
      if (parsed.schemaVersion === 1 && parsed.installs && typeof parsed.installs === 'object') return parsed;
    } catch {}
    return { schemaVersion: 1, installs: {} };
  }

  async save(manifest) {
    await fsp.mkdir(path.dirname(this.manifestPath), { recursive: true });
    const temporaryPath = `${this.manifestPath}.${crypto.randomUUID()}.tmp`;
    await fsp.writeFile(temporaryPath, JSON.stringify(manifest, null, 2), { mode: 0o600 });
    await fsp.rename(temporaryPath, this.manifestPath);
  }

  async recordInstall({ windowerPath, addon, result }) {
    const manifest = this.load();
    const sourceRef = parseSourceRef(addon.downloadUrl);
    const sourceRevision = await this.revisionFetcher(addon.repositoryUrl, sourceRef);
    const installedAt = new Date(this.now()).toISOString();
    manifest.installs[installKey(windowerPath, addon.folderName)] = {
      addonId: addon.id || null,
      name: addon.name || addon.folderName,
      folderName: addon.folderName,
      windowerPath: path.resolve(windowerPath),
      downloadUrl: addon.downloadUrl,
      repositoryUrl: addon.repositoryUrl || null,
      catalogVersion: addon.version || null,
      detectedVersion: result.detectedVersion || null,
      sourceRef,
      sourceRevision,
      latestRevision: sourceRevision,
      remoteCheckedAt: sourceRevision ? installedAt : null,
      archiveSha256: result.archiveSha256,
      fileHashes: result.fileHashes,
      installedAt,
    };
    await this.save(manifest);
    return manifest.installs[installKey(windowerPath, addon.folderName)];
  }

  async removeInstall(windowerPath, folderName) {
    const manifest = this.load();
    delete manifest.installs[installKey(windowerPath, folderName)];
    await this.save(manifest);
  }

  async isModified(addonsDirectory, entry) {
    const root = resolveWithin(addonsDirectory, entry.folderName);
    for (const [relativePath, expectedHash] of Object.entries(entry.fileHashes || {})) {
      try {
        const actualHash = await hashFile(resolveWithin(root, ...relativePath.split('/')));
        if (actualHash !== expectedHash) return true;
      } catch { return true; }
    }
    return false;
  }

  async getStatuses({ windowerPath, addons, forceRemote = false }) {
    const manifest = this.load();
    const addonsDirectory = path.join(windowerPath, 'addons');
    let changed = false;

    const statuses = await Promise.all(addons.map(async addon => {
      const folderName = addon.folder_name;
      let folderPath;
      try { folderPath = resolveWithin(addonsDirectory, folderName); } catch { return [addon.id, { state: 'not-installed' }]; }
      if (!fs.existsSync(folderPath)) return [addon.id, { state: 'not-installed' }];

      const entry = manifest.installs[installKey(windowerPath, folderName)];
      if (!entry || (entry.addonId && entry.addonId !== addon.id)) {
        return [addon.id, { state: 'unknown-source', installed: true }];
      }

      const modified = await this.isModified(addonsDirectory, entry);
      const checkedAt = entry.remoteCheckedAt ? Date.parse(entry.remoteCheckedAt) : 0;
      if (entry.repositoryUrl && (forceRemote || this.now() - checkedAt >= REMOTE_CACHE_MS)) {
        const revision = await this.revisionFetcher(entry.repositoryUrl, entry.sourceRef);
        entry.latestRevision = revision || entry.latestRevision || null;
        entry.remoteCheckedAt = new Date(this.now()).toISOString();
        changed = true;
      }

      const urlChanged = normalizeDownloadUrl(entry.downloadUrl) !== normalizeDownloadUrl(addon.download_url);
      const versionChanged = Boolean(addon.version && entry.catalogVersion && addon.version !== entry.catalogVersion);
      const revisionChanged = Boolean(entry.sourceRevision && entry.latestRevision && entry.sourceRevision !== entry.latestRevision);
      const updateAvailable = urlChanged || versionChanged || revisionChanged;
      const state = updateAvailable ? 'update-available' : modified ? 'modified' : 'installed';
      return [addon.id, {
        state,
        installed: true,
        modified,
        updateAvailable,
        installedAt: entry.installedAt,
        installedVersion: entry.detectedVersion || entry.catalogVersion || entry.sourceRef?.name || entry.sourceRevision?.slice(0, 7) || null,
        latestVersion: addon.version || entry.latestRevision?.slice(0, 7) || null,
      }];
    }));

    if (changed) await this.save(manifest);
    return Object.fromEntries(statuses);
  }
}

module.exports = {
  InstalledAddonService,
  fetchGitHubRevision,
  installKey,
  normalizeDownloadUrl,
  parseGitHubRepository,
  parseSourceRef,
};
