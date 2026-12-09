# Reseller for Hestia

An independent reseller addon for [HestiaCP](https://hestiacp.com/). An administrator chooses which existing Hestia packages each reseller may offer. Resellers create and manage only their own ordinary Hestia customer accounts from a dedicated panel. There is no billing system.

**Development preview. Use an isolated test server; this release is not ready for production.** External-service and newer-version compatibility checks remain unfinished.

## Features

- Manage customer accounts and approved hosting packages without giving resellers Hestia administrator access.
- Browse and search owned customers in a Hestia-style USER list and see their WEB, DNS, MAIL, database, CRON and backup resources together. Search the combined service lists or select a customer to scope the tabs to that account.
- Open a customer's WEB site, its enabled visitor statistics, or enabled webmail directly from the relevant Hestia-style service list.
- Select up to 20 owned customers in the USER list to suspend or restore them together. Each account is checked again before the native Hestia action; any partial failure is reported by username.
- Select up to 20 owned WEB, DNS, MAIL, database or CRON resources from a combined service list to suspend or restore them together. The whole selection is checked against the current list before any action, and each resource is checked again by the backend.
- Delete an owned WEB, DNS, MAIL, database, CRON or backup item directly from its combined list row, or delete up to 20 selected items after typing the exact selection count. The addon checks the current page before a batch deletion and checks each item again before its native Hestia delete command.
- Start a new WEB, DNS, MAIL, database, CRON or backup item from its combined service list by choosing an owned customer. Manage an item directly from its row; suspension and restoration apply where the service supports them. Select-all is available when the current page fits the 20-item bulk limit.
- The combined BACKUP list offers direct download when a local archive is ready, remote fetch when configured, and confirmed restore or delete actions for supported providers. A legacy Google backup requires a local copy before restore; its fetch and delete actions are unavailable on Hestia 1.10.10.
- Admin package approvals govern new customer accounts and package changes. Revoking an approval does not silently change existing native Hestia accounts.
- Follow the signed-in user's Hestia theme, including the built-in dark theme. The addon uses Hestia's stylesheets and panel layout, navigation, toolbar, form, button and responsive list components without changing Hestia files. Customer actions stay on addon-owned routes with ownership checks.
- Manage customer WEB, DNS, MAIL, databases, cron jobs, backups, files and account settings. WEB domains can use a selected IP and optionally create their DNS zone and MAIL domain. WEB and MAIL domains can generate or replace manual certificates through Hestia's native commands, show certificate details and explicitly reveal the installed certificate and key. DNS records can change their internal ID. Customers can still sign in to their own Hestia accounts.
- A WEB alias can optionally add its matching A/AAAA record when it is a one-label subdomain of an existing customer DNS zone. Removing a WEB alias leaves DNS records intact; remove them explicitly in the DNS screen if needed.
- FTP accounts can start in an existing customer-owned folder within their WEB domain. WEB and MAIL backup exclusions accept multiple paths or mailboxes in a single domain entry, as in Hestia.
- Download an owned WEB site as a ZIP through Hestia's native `v-dump-site` command. The addon streams the archive and removes its file after the transfer; Hestia's scheduled cleanup remains a fallback.
- Optionally email credentials when creating a reseller, customer, MAIL, FTP or database account, or changing a MAIL or FTP password. The email is requested only after a successful operation and contains the password in plain text, as in Hestia's native forms.
- Use Hestia's available Quick Install apps, database tools, backup providers and optional Restic snapshots where configured by the administrator.
- Open Hestia's native FileGator for an owned customer, with customer-specific SFTP access and a separate temporary directory. File browsing, uploads, downloads, editing, search, ZIP operations and deletion use the installed FileGator. A Web Terminal is available when Hestia enables it and the customer has an allowed shell.
- Restore a full backup or selected components through Hestia's native backup queue. The panel reports when a task is scheduled; completion must be checked after the queue runs.

The addon checks customer ownership and package policy on each privileged request. It installs its own panel route, assets and backend, without modifying Hestia core files or using a shared administrator API key.

## Install

Requires a local HestiaCP installation, Python 3, Git and root access. This candidate was tested with HestiaCP 1.10.10. On a test server:

```sh
bash -o pipefail -c 'curl -fsSL https://raw.githubusercontent.com/orloxgr/reseller-for-hestia/v0.1.42/tools/bootstrap.sh | sudo sh -s -- install v0.1.42'
```

The installer checks out the specified release tag in a temporary directory, installs the addon, and removes that checkout. Review the script at the same URL before running it as root. Omitting the tag uses the latest development `main` branch. Upgrade and uninstall refuse changed addon-managed files; releases carry an inventory of their code files so unrelated content is not overwritten or removed.

Verify the installed addon files at any time with `sudo python3 /opt/reseller-for-hestia/tools/manage.py check`. This read-only command reports missing or changed addon files and does not modify Hestia.

Sign in to Hestia as an administrator, open **Reseller**, create a reseller and assign approved packages. The reseller then signs in with their own Hestia account and opens the same menu.

## Upgrade

```sh
bash -o pipefail -c 'curl -fsSL https://raw.githubusercontent.com/orloxgr/reseller-for-hestia/v0.1.42/tools/bootstrap.sh | sudo sh -s -- upgrade v0.1.42'
```

When upgrading from the old Files screen, the installer checks for active file jobs and cleans interrupted staging with the previous release before switching. After a successful switch, it removes that release and its custom file worker.
An active customer File Manager request temporarily blocks upgrade; retry after the request finishes.

## Uninstall

```sh
sudo python3 /opt/reseller-for-hestia/tools/manage.py uninstall
```

Uninstall removes the addon code, route, assets, menu entry, sudo rule, state and FileGator temporary storage. Native Hestia accounts and their content remain. It refuses unknown files in addon state. Finish any legacy file or database jobs and close Web Terminal sessions first. Recover any interrupted WEB IP or DKIM selector change from the reseller dashboard before uninstalling.
An active customer File Manager request temporarily blocks uninstall; retry after the request finishes.

## Current limits

- The customer File Manager follows Hestia's administrator `FILE_MANAGER` setting and requires the installed FileGator and working local SFTP. On the tested FileGator 7.16.9 installation, an SSH server offering only an Ed25519 host key could not connect; adding a standard RSA host key resolved it.
- When Hestia's SFTP jail is enabled, native account creation and deletion can restart SSH. The addon spaces its own account changes to avoid exhausting the default systemd restart limit; simultaneous changes made directly in Hestia or by other software remain outside its control.
- Database SQL export requires private mount namespace support from `unshare` and `mount`.
- Customer transfer and deletion wait for native Hestia backup tasks and addon SQL exports to finish. Transfer changes reseller access to the addon; credentials and keys already known to the previous reseller remain valid until an administrator rotates them.
- Active customer File Manager and Web Terminal requests also prevent transfer, deletion or suspension until those requests finish.
- Active customer backup, SQL export and WEB log downloads prevent ownership transfer until the stream ends.
- Verify remote FTP backup uploads on hosts that confine Hestia's FTP client with AppArmor; Hestia can list a remote backup even when an upload fails.
- Local, SFTP, FTP and Rclone backup flows passed on isolated labs. B2 still needs a real-provider test. Hestia 1.10.10 lists legacy Google backup metadata but has no `google_download` or `google_delete` implementation; the addon does not offer fetch or delete for those entries. An administrator must provide a local copy for restore and manage any remote copy separately.
- WEB Let's Encrypt issuance passed through a temporary public ACME-only tunnel on an isolated Hestia lab. MAIL issuance and a direct public-DNS test remain.
- The addon refuses an individual WEB, DNS or MAIL domain deletion if Hestia's native deletion would match another domain name.

The code passed automated unit and security checks without skips on Linux Hestia labs. Real reseller sessions covered customer isolation, major resource flows, install, live-customer addon upgrade and clean uninstall, including on a server with existing users and addons. These results do not replace the remaining release checks.

Run the local checks with:

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```

Maintainers can build the reproducible source archive and SHA-256 file with `python3 tools/build_release.py` from a Git checkout. The builder archives Git-indexed bytes, so line endings do not change the archive across platforms. Stage or revert tracked changes before building; untracked files in `src` or `panel` are refused.

Licensed under GPL-3.0-or-later.
