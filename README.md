# FFXI Addon HUB

A community desktop manager for **Final Fantasy XI Windower 4**. Browse community addons, install them safely, track versions and local changes, organize packs, review addons, and connect with other players.

Built with Electron and Supabase.

## Screenshots

<img width="1202" height="751" alt="Browse addons" src="https://github.com/user-attachments/assets/d7466d82-db53-4ff6-92ea-3653a1ea5c4a" />
<img width="1202" height="751" alt="Tracked addon library" src="https://github.com/user-attachments/assets/d8d80ced-3ef3-48cf-8e50-c9fb667548f0" />
<img width="1920" height="1032" alt="User profile" src="https://github.com/user-attachments/assets/cec49892-7348-4cbf-b01f-f24236ba9a8f" />
<img width="1920" height="1032" alt="Friends" src="https://github.com/user-attachments/assets/09e78931-ae56-4e67-9edd-799342ddb6de" />
<img width="1920" height="1032" alt="Direct messages" src="https://github.com/user-attachments/assets/e1949d8f-3ff2-48a2-a24d-6a20f60ab522" />
<img width="1920" height="1032" alt="Addon overview" src="https://github.com/user-attachments/assets/933a5896-c84c-42b5-b217-447f4c203016" />
<img width="1920" height="1032" alt="Sanitized addon README" src="https://github.com/user-attachments/assets/48c4f512-6113-40eb-a83b-be6f872edf0a" />

## Download

Open the [latest release](../../releases/latest) and choose the package for your platform:

| Platform | Package |
|---|---|
| Windows x64 | `FFXI-Addon-HUB-Setup-x.x.x.exe` |
| Ubuntu / Debian x64 | `ffxi-addon-hub_x.x.x_amd64.deb` |
| Fedora / RHEL / openSUSE x64 | `ffxi-addon-hub-x.x.x.x86_64.rpm` |
| Linux x64 | `FFXI-Addon-HUB-x.x.x.AppImage` or ZIP |

On Windows, run the installer to create Start Menu and desktop shortcuts.

Debian or Ubuntu:

```bash
sudo dpkg -i ffxi-addon-hub_*.deb
```

Fedora, RHEL, or openSUSE:

```bash
sudo dnf install ffxi-addon-hub-*.rpm
```

AppImage:

```bash
chmod +x FFXI-Addon-HUB-*.AppImage
./FFXI-Addon-HUB-*.AppImage
```

When using Wine or a Steam Deck, select the Windower root inside the relevant Wine prefix. Windower 4 support on Linux can vary by installation.

The packaged app checks for HUB updates automatically. Browsing, installing, tracking, and removing addons do not require an account. Reviews, profiles, friends, messaging, submissions, and pack creation require sign-in.

## Features

- **Browse and search** — Search community addons by name, author, keyword, and tag.
- **Safe installation** — Download, validate, stage, and install addon archives directly into the configured Windower directory.
- **Tracked library** — See installed versions, available updates, local modifications, and existing untracked folders.
- **Update checks** — Compare tracked GitHub branch or tag revisions, catalog versions when present, and changed download sources.
- **Addon packs** — Browse shared packs and install selected addons while recording each installation.
- **Ratings and reviews** — Review addons and see aggregate ratings.
- **Profiles and friends** — Maintain a public profile, private notes, friend requests, and user discovery.
- **Encrypted direct messages** — Encrypt message content locally before storing it in Supabase.
- **Community submissions** — Submit individual addons, upload ZIP archives, or import repositories from GitHub.
- **Moderation tools** — Review submissions and reports, update tags, and publish announcements.
- **Desktop updates** — Download application releases through `electron-updater` and GitHub Releases.
- **Keyboard shortcuts** — `Ctrl+1` Browse · `Ctrl+2` Library · `Ctrl+3` Profile · `Ctrl+4` Messages.

## Getting Started

### 1. Select Windower

Open **Settings**, choose **Browse for Folder**, and select the Windower root—the directory containing the `addons` folder. A typical Windows path is `C:\Windower`.

The selected location is validated for structure and write access, then stored by the Electron main process. If an older release stored the path only in browser storage, you may need to select it once after upgrading.

### 2. Install an addon

Open **Browse**, select an addon, and choose **Install**. The HUB downloads the archive over HTTPS, validates it, extracts it into a temporary staging directory, and moves the completed addon into `Windower/addons`.

Reinstalling an existing untracked folder requires confirmation because the catalog copy replaces that folder.

### 3. Use the tracked library

Open **My Library** to see recognized catalog addons found in your Windower directory. Status badges mean:

| Status | Meaning |
|---|---|
| **Installed** | The tracked files match the version installed by the HUB. |
| **Update available** | The catalog source, catalog version, or tracked GitHub revision has changed. |
| **Modified** | At least one tracked installed file was edited or removed locally. Additional generated configuration files are ignored. |
| **Untracked** | The folder exists, but it was not installed by the HUB or has no matching local manifest entry. |

Choose **Check for Updates** to force a fresh GitHub revision check. Normal checks use a 30-minute cache. Reinstall an untracked addon from its catalog entry to begin tracking it.

### 4. Sign in when needed

An account is optional for addon management. Sign in to:

- Write or edit reviews.
- Maintain a profile and private notes.
- Add friends and exchange encrypted messages.
- Submit addons and create packs.
- Access moderation features when authorized.

## Version and Integrity Tracking

Every successful managed installation records a local manifest entry containing:

- Catalog addon ID and folder name.
- Download and repository URLs.
- Parsed branch or tag when it can be derived from the archive URL.
- GitHub commit revision when available.
- `_addon.version` detected from Lua source when present.
- SHA-256 hash of the downloaded archive.
- SHA-256 hashes for installed files.
- Installation timestamp.

The manifest is local to the computer and Windower path. Query strings are ignored when comparing download URLs so expiring signed URLs do not create false updates. GitHub checks use the unauthenticated GitHub API and can therefore be limited by GitHub rate limits.

Version tracking begins with installations made by this release. Existing folders are intentionally reported as **Untracked** instead of being silently claimed. Backup and rollback support is not yet included, so preserve important custom files before replacing an addon.

## Security Model

The desktop app treats catalog content and addon archives as untrusted input:

- Renderer code runs with context isolation, Node integration disabled, and Electron sandboxing enabled.
- New windows and unexpected renderer navigation are blocked.
- The preload bridge exposes explicit IPC operations rather than Node.js APIs.
- Sensitive IPC calls validate their sender, and authenticated operations verify the active Supabase user in the main process.
- External links and downloads require HTTPS; external links cannot contain embedded credentials.
- Remote README Markdown is converted and sanitized before display.
- Addon folder names and archive paths must remain inside the configured `Windower/addons` directory.
- Archives reject unsafe paths and symbolic links and are limited to 50 MB downloaded, 200 MB extracted, and 5,000 entries.
- Installation uses a staging directory and restores the prior addon if replacement fails.
- Sessions and messaging private keys use Electron `safeStorage`. If OS credential encryption is unavailable, sessions are not persisted and encrypted messaging key creation is disabled.
- Supabase Row Level Security remains the final authorization boundary for hosted data.

The bundled Supabase anon key is public by design. Never put a Supabase service-role key, GitHub token, signing credential, or other secret in `config.js` or renderer-accessible code.

## Messaging Notes

Message bodies use a per-conversation AES-256-GCM key wrapped for each participant with RSA-OAEP. Private RSA keys remain on the local device and are encrypted with the operating system credential store.

Key transfer and recovery across multiple devices are not implemented yet. To avoid corrupting existing conversations, the app refuses to overwrite an account public key when a different device already owns the corresponding private key. Legacy plaintext messages can still be displayed.

## Local Data

The app stores the following under Electron's platform-specific user-data directory:

| Data | Purpose |
|---|---|
| `preferences.json` | Main-process-owned Windower path. |
| `installed-addons.json` | Local version, source, archive hash, and file-integrity manifest. |
| `session.json` | OS-encrypted Supabase session tokens when credential encryption is available. |
| `keys/<user-id>.json` | OS-encrypted local messaging keypair. |
| Electron log files | Updater and diagnostic logs. |

Profile data, reviews, packs, reports, announcements, friendships, encrypted message records, and public upload URLs are stored in Supabase according to the deployed RLS policies.

## Development

### Requirements

- Node.js 22 LTS
- npm
- Windows or Linux packaging prerequisites for the targets you intend to build

### Local setup

```bash
git clone https://github.com/Garyfromwork/FFXI-Addon-HUB.git
cd FFXI-Addon-HUB
npm ci
npm start
```

`config.js` contains the Supabase project URL and public anon key used by the app:

```js
module.exports = {
  supabaseUrl: 'https://your-project.supabase.co',
  supabaseKey: 'your-public-anon-key',
};
```

The release workflow generates this file from `SUPABASE_URL` and `SUPABASE_KEY` repository secrets. Only an anon key is appropriate here because `config.js` is included in packaged releases.

### Project layout

| Path | Responsibility |
|---|---|
| `main.js` | Electron lifecycle, Supabase access, authentication, and IPC handlers. |
| `preload.js` | Restricted renderer-to-main bridge. |
| `index.html` | Current renderer UI, styles, and feature controllers. |
| `archive-service.js` | Bounded downloads, archive validation, staged installation, hashing, and version detection. |
| `installed-addon-service.js` | Local manifest, GitHub revisions, modification checks, and status calculation. |
| `markdown-service.js` | Markdown rendering and HTML sanitization. |
| `security.js` | URL, IPC sender, folder-name, and path-containment validation. |
| `test/` | Node test-runner security and installation-manifest regression tests. |
| `.github/workflows/ci.yml` | Windows and Linux pull-request verification. |
| `.github/workflows/release.yml` | Tagged Windows and Linux release builds. |

### Checks

```bash
npm run check
npm run test
npm run audit:prod
```

`npm run check` performs JavaScript syntax validation and runs the Node test suite. CI runs the checks and the production dependency audit on both Windows and Linux.

### Build

Build the current platform without publishing:

```bash
npm run build
```

Artifacts are written to `dist/`.

### Release

Tagged releases are built by GitHub Actions. Windows and Linux use separate release scripts so each runner builds only its native targets:

```bash
npm run release:win
npm run release:linux
```

Publishing requires `GH_TOKEN`. Bump `version` in `package.json`, create a `v*` tag, and push the tag to start the release workflow.

Windows code signing requires the appropriate electron-builder signing environment variables and certificate material. Do not store signing credentials in the repository.

## Self-Hosting

Self-hosting requires a Supabase project with the schema, storage buckets, functions, and RLS policies used by the current app. The application currently references at least:

- `addons`, `profiles`, `reviews`, and `messages`
- `conversation_keys` and `friendships`
- `addon_packs` and `addon_pack_items`
- `reports` and `announcements`
- `avatars`, `addon-files`, and screenshot storage buckets

The repository does not yet contain authoritative Supabase migrations. The older partial SQL example was removed because it did not describe the current feature set or all required ownership policies. Do not deploy permissive placeholder policies. Export the production schema or add reviewed migrations before treating a fork as a turnkey hosted deployment.

All user-owned mutations should enforce `auth.uid()` ownership in RLS, and administrative mutations should verify an administrator claim or protected profile flag at the database boundary.

## Technology

| Layer | Technology |
|---|---|
| Desktop shell | Electron 42 |
| Renderer | Vanilla HTML, CSS, and JavaScript |
| Backend, authentication, and database | Supabase |
| Object storage | Supabase Storage |
| Message encryption | Node.js `crypto`, RSA-OAEP, and AES-256-GCM |
| Markdown | `marked` and `sanitize-html` |
| Archive handling | `adm-zip` with application-level validation and limits |
| Desktop updates | `electron-updater` and GitHub Releases |
| Packaging | `electron-builder` |
| Tests | Node.js built-in test runner |

## License

ISC © 2026 Garyfromwork
