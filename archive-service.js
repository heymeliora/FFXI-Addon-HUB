const fs = require('fs');
const fsp = require('fs/promises');
const path = require('path');
const crypto = require('crypto');
const AdmZip = require('adm-zip');
const { assertSafePathSegment, resolveWithin, validateHttpUrl } = require('./security');

const MAX_DOWNLOAD_SIZE = 50 * 1024 * 1024;
const MAX_EXTRACTED_SIZE = 200 * 1024 * 1024;
const MAX_FILE_COUNT = 5000;
const DOWNLOAD_TIMEOUT_MS = 30_000;

async function downloadArchive(downloadUrl) {
  validateHttpUrl(downloadUrl);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), DOWNLOAD_TIMEOUT_MS);
  try {
    const response = await fetch(downloadUrl, { signal: controller.signal, redirect: 'follow' });
    if (!response.ok) throw new Error(`Download failed (${response.status}).`);
    validateHttpUrl(response.url);
    const declaredSize = Number(response.headers.get('content-length'));
    if (Number.isFinite(declaredSize) && declaredSize > MAX_DOWNLOAD_SIZE) {
      throw new Error('Addon archive exceeds the 50 MB download limit.');
    }

    const chunks = [];
    let received = 0;
    for await (const chunk of response.body) {
      received += chunk.length;
      if (received > MAX_DOWNLOAD_SIZE) throw new Error('Addon archive exceeds the 50 MB download limit.');
      chunks.push(Buffer.from(chunk));
    }
    return {
      buffer: Buffer.concat(chunks, received),
      finalUrl: response.url,
      etag: response.headers.get('etag'),
      lastModified: response.headers.get('last-modified'),
    };
  } finally {
    clearTimeout(timer);
  }
}

function isSymlink(entry) {
  const unixMode = (entry.header.attr >>> 16) & 0xffff;
  return (unixMode & 0xf000) === 0xa000;
}

function validateArchivePath(relative) {
  if (typeof relative !== 'string' || !relative || relative.startsWith('/') || /^[a-z]:/i.test(relative)) {
    throw new Error('Addon archive contains an unsafe path.');
  }
  const parts = relative.replace(/\\/g, '/').split('/');
  if (parts.some(part => !part || part === '.' || part === '..')) {
    throw new Error('Addon archive contains an unsafe path.');
  }
  return parts;
}

function prepareEntries(buffer) {
  const zip = new AdmZip(buffer);
  const entries = zip.getEntries();
  if (!entries.length) throw new Error('The addon archive is empty.');
  if (entries.length > MAX_FILE_COUNT) throw new Error(`Addon archive contains more than ${MAX_FILE_COUNT} entries.`);

  const normalized = entries.map(entry => ({
    entry,
    name: entry.entryName.replace(/\\/g, '/').replace(/^\.\//, ''),
  }));
  const firstSegments = normalized.map(x => x.name.split('/')[0]).filter(Boolean);
  const commonRoot = firstSegments.length && firstSegments.every(x => x === firstSegments[0]) &&
    normalized.some(x => x.name.includes('/')) ? firstSegments[0] : null;

  let extractedSize = 0;
  const files = [];
  for (const item of normalized) {
    if (item.entry.isDirectory) continue;
    if (isSymlink(item.entry)) throw new Error('Symbolic links are not allowed in addon archives.');
    const relative = commonRoot ? item.name.slice(commonRoot.length + 1) : item.name;
    if (!relative) continue;
    const parts = validateArchivePath(relative);
    extractedSize += item.entry.header.size;
    if (extractedSize > MAX_EXTRACTED_SIZE) throw new Error('Addon exceeds the 200 MB extracted-size limit.');
    files.push({ entry: item.entry, parts });
  }
  if (!files.length) throw new Error('The addon archive contains no files.');
  return files;
}

function detectAddonVersion(relativePath, contents) {
  if (!relativePath.toLowerCase().endsWith('.lua') || contents.length > 2 * 1024 * 1024) return null;
  const match = contents.toString('utf8').match(/_addon\.version\s*=\s*['"]([^'"]{1,64})['"]/i);
  return match ? match[1].trim() : null;
}

async function installArchive({ downloadUrl, addonsDirectory, addonName }) {
  assertSafePathSegment(addonName, 'addon folder name');
  const target = resolveWithin(addonsDirectory, addonName);
  const staging = resolveWithin(addonsDirectory, `.install-${crypto.randomUUID()}`);
  const backup = resolveWithin(addonsDirectory, `.backup-${crypto.randomUUID()}`);
  const download = await downloadArchive(downloadUrl);
  const { buffer } = download;
  const files = prepareEntries(buffer);
  const fileHashes = {};
  let detectedVersion = null;

  await fsp.mkdir(staging, { recursive: false });
  try {
    for (const file of files) {
      const destination = resolveWithin(staging, ...file.parts);
      await fsp.mkdir(path.dirname(destination), { recursive: true });
      const contents = file.entry.getData();
      await fsp.writeFile(destination, contents, { flag: 'wx' });
      const relativePath = file.parts.join('/');
      fileHashes[relativePath] = crypto.createHash('sha256').update(contents).digest('hex');
      if (!detectedVersion) detectedVersion = detectAddonVersion(relativePath, contents);
    }

    const targetExists = fs.existsSync(target);
    if (targetExists) await fsp.rename(target, backup);
    try {
      await fsp.rename(staging, target);
      if (targetExists) await fsp.rm(backup, { recursive: true, force: true });
    } catch (error) {
      if (targetExists && !fs.existsSync(target) && fs.existsSync(backup)) await fsp.rename(backup, target);
      throw error;
    }
  } finally {
    await fsp.rm(staging, { recursive: true, force: true }).catch(() => {});
    await fsp.rm(backup, { recursive: true, force: true }).catch(() => {});
  }

  return {
    archiveSha256: crypto.createHash('sha256').update(buffer).digest('hex'),
    detectedVersion,
    fileHashes,
    finalUrl: download.finalUrl,
    etag: download.etag,
    lastModified: download.lastModified,
  };
}

module.exports = {
  MAX_DOWNLOAD_SIZE,
  MAX_EXTRACTED_SIZE,
  MAX_FILE_COUNT,
  downloadArchive,
  detectAddonVersion,
  installArchive,
  prepareEntries,
  validateArchivePath,
};
