const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const crypto = require('node:crypto');
const {
  InstalledAddonService,
  normalizeDownloadUrl,
  parseGitHubRepository,
  parseSourceRef,
} = require('../installed-addon-service');

async function fixture(t) {
  const root = await fsp.mkdtemp(path.join(os.tmpdir(), 'ffxi-hub-manifest-'));
  t.after(() => fsp.rm(root, { recursive: true, force: true }));
  const windowerPath = path.join(root, 'Windower');
  const addonPath = path.join(windowerPath, 'addons', 'Example');
  await fsp.mkdir(addonPath, { recursive: true });
  const contents = Buffer.from("_addon.version = '1.2.3'");
  await fsp.writeFile(path.join(addonPath, 'Example.lua'), contents);
  return { root, windowerPath, addonPath, contents };
}

test('parses GitHub repositories, refs, and stable download URLs', () => {
  assert.deepEqual(parseGitHubRepository('https://github.com/example/project'), { owner: 'example', repo: 'project' });
  assert.deepEqual(parseSourceRef('https://github.com/example/project/archive/refs/heads/main.zip'), { type: 'branch', name: 'main' });
  assert.deepEqual(parseSourceRef('https://codeload.github.com/example/project/zip/refs/tags/v1.2.3'), { type: 'tag', name: 'v1.2.3' });
  assert.equal(normalizeDownloadUrl('https://example.com/addon.zip?token=one'), 'https://example.com/addon.zip');
});

test('records installs and detects local modifications and catalog updates', async t => {
  const { root, windowerPath, addonPath, contents } = await fixture(t);
  let currentTime = Date.parse('2026-07-31T12:00:00Z');
  let currentRevision = 'abc123';
  const service = new InstalledAddonService(path.join(root, 'installed-addons.json'), {
    revisionFetcher: async () => currentRevision,
    now: () => currentTime,
  });
  const addon = {
    id: 'addon-1', name: 'Example', folderName: 'Example', version: null,
    downloadUrl: 'https://github.com/example/project/archive/refs/heads/main.zip',
    repositoryUrl: 'https://github.com/example/project',
  };
  await service.recordInstall({
    windowerPath,
    addon,
    result: {
      archiveSha256: 'archive-hash', detectedVersion: '1.2.3',
      fileHashes: { 'Example.lua': crypto.createHash('sha256').update(contents).digest('hex') },
    },
  });

  const catalogAddon = {
    id: 'addon-1', folder_name: 'Example', version: null,
    download_url: addon.downloadUrl, repository_url: addon.repositoryUrl,
  };
  let statuses = await service.getStatuses({ windowerPath, addons: [catalogAddon] });
  assert.equal(statuses['addon-1'].state, 'installed');
  assert.equal(statuses['addon-1'].installedVersion, '1.2.3');

  await fsp.writeFile(path.join(addonPath, 'Example.lua'), 'locally modified');
  statuses = await service.getStatuses({ windowerPath, addons: [catalogAddon] });
  assert.equal(statuses['addon-1'].state, 'modified');

  currentRevision = 'def456';
  currentTime += 31 * 60 * 1000;
  statuses = await service.getStatuses({ windowerPath, addons: [catalogAddon], forceRemote: true });
  assert.equal(statuses['addon-1'].state, 'update-available');
  assert.equal(statuses['addon-1'].latestVersion, 'def456');

  statuses = await service.getStatuses({
    windowerPath,
    addons: [{ ...catalogAddon, download_url: 'https://github.com/example/project/archive/refs/tags/v2.zip' }],
  });
  assert.equal(statuses['addon-1'].state, 'update-available');
  assert.equal(statuses['addon-1'].modified, true);
});

test('marks existing unmanaged folders as unknown source', async t => {
  const { root, windowerPath } = await fixture(t);
  const service = new InstalledAddonService(path.join(root, 'installed-addons.json'));
  const statuses = await service.getStatuses({
    windowerPath,
    addons: [{ id: 'addon-1', folder_name: 'Example', download_url: '', repository_url: null }],
  });
  assert.deepEqual(statuses['addon-1'], { state: 'unknown-source', installed: true });
});
