# Reseller for Hestia

An independent reseller addon for [HestiaCP](https://hestiacp.com/). Administrators approve which existing hosting packages each reseller can use. Resellers create and manage their own customer accounts from a dedicated panel, with access to customer websites, DNS, mail, databases, cron jobs, backups, files and account settings. The addon has no billing features.

WEB domains can use Hestia's available Quick Install applications. The addon checks domain ownership and requires an empty default WEB root before installation; database installers can create a database or reuse one already owned by the customer.
On NGINX-only Hestia servers, resellers can manage FastCGI cache for their customers' WEB domains when the administrator allows WEB template changes.
The customer view includes a Web Terminal when the administrator enables Hestia's `WEB_TERMINAL` setting and gives that customer an allowed login shell. Commands run under the customer's system UID. Terminal sessions close when the page is left, the customer is suspended, the shell or administrator setting is revoked, or the session times out.

**Status: development preview. Use an isolated test server; this is not ready for production.** Some Hestia user functions and compatibility checks are still in progress.

Tested with HestiaCP 1.10.9 and 1.10.10, including an update from 1.10.9 to 1.10.10 with live reseller accounts.
A same-version Hestia 1.10.10 package reinstall also preserved live reseller, customer, WEB, DNS, MAIL, CRON and file access; native customer login and clean addon uninstall passed afterward.
A 500 MiB SQL export and a ZIP job were tested through the panel with their workers paused beyond 300 seconds. MySQL and PostgreSQL creation and SQL export were tested through real reseller sessions.
Remote backup flows were tested through reseller sessions with SFTP, FTP and rclone targets.
The backup view can restore several selected components in one native Hestia task. Exact-name selection was checked in a real panel session with similar domain and directory names. The addon checks WEB, DNS and MAIL domain deletions for native Hestia name collisions and refuses unsafe individual deletions; customer deletion uses a verified native deletion order.
A real ClamAV and Exim lab test rejected an antivirus test message after protection was enabled through the reseller panel.
When an administrator enables Hestia's native phpMyAdmin SSO, a reseller can open an owned MySQL database from the customer view without exposing the database password. This was tested through a real external reseller session; a second reseller was denied.
The same flow was tested with a separate MariaDB server registered as a Hestia database host and configured in phpMyAdmin; the reseller created a remote database and SSO selected the matching server.
A suspended customer cannot start phpMyAdmin SSO, even from a previously opened form; the link returns when the customer is restored.
Resellers can set each customer's native default list sort order to date or name from the account view.
The source archive passed all unit and security checks on the isolated Linux lab without skipped tests. The Web Terminal also passed real reseller panel and customer UID tests, including foreign-reseller denial, concurrent opens, configuration and shell revocation, and install/uninstall locking. A real Chrome session opened the terminal, ran a command, closed it and navigated to Files and DB. Complete WEB access and error log downloads passed real panel tests, including byte ranges and foreign-reseller denial. An injected validation failure during an addon upgrade restored the previous code, route and static assets; retry and uninstall passed.

## Install

Requires a local HestiaCP installation with Python 3 and root access. The installer checks for Hestia and its supported panel integration points. On a test server:

```sh
sudo git clone https://github.com/orloxgr/reseller-for-hestia.git /usr/local/src/reseller-for-hestia
sudo python3 /usr/local/src/reseller-for-hestia/tools/manage.py install
```

Sign in to Hestia as an administrator and open **Reseller** in the menu. Create a reseller and assign an approved set of existing Hestia packages. The reseller then signs in with their own Hestia account and uses the same menu to manage customers.

To upgrade, pull the latest code and run the installer again:

```sh
sudo git -C /usr/local/src/reseller-for-hestia pull --ff-only
sudo python3 /usr/local/src/reseller-for-hestia/tools/manage.py install
```

To uninstall:

```sh
sudo python3 /usr/local/src/reseller-for-hestia/tools/manage.py uninstall
```

Uninstall removes the addon's code, panel route, menu entry, sudo rule and state. Native Hestia accounts and their content remain intact; the installer lists remaining accounts before it removes the addon's state.
If an account is removed or replaced outside the addon, the administrator can detach its stale reseller link after any pending jobs are resolved. Detaching never changes the native Hestia account.
If an addon request, ZIP job or Web Terminal session is running, install or uninstall asks you to retry when it finishes. Close active terminals first.
An interrupted WEB IP change must be recovered from the reseller dashboard before uninstall.

## Design

The addon does not change existing Hestia files. It installs its own route, JavaScript assets and menu script and calls native Hestia commands through a backend that checks reseller ownership and package policy on every request. It uses no shared administrator API key. Customer accounts remain normal Hestia users and can sign in directly.
When an administrator configures Hestia's Restic repository and enables incremental backups in a customer package, the reseller panel can schedule and browse snapshots, restore selected contents, and delete snapshots. Local-repository lab tests covered file, WEB, DNS, MAIL, DB, CRON, user-directory and full-snapshot restores, foreign-reseller denial, and cleanup of native deletion staging.
The panel shows whether Hestia still has a snapshot or restore task for that customer in its backup queue. Scheduling does not mean the task has finished: verify the snapshot or restored content after it leaves the queue. A temporary repository outage and successful native retry were tested in the lab.
A hard-killed native Restic backup remained queued and completed after an administrator unlocked that customer's repository and retried the Hestia queue. The addon leaves native Restic locks and queue entries under Hestia's control.
A hard-killed file restore also remained queued; Hestia removed its temporary staging, and a native retry restored the exact file content without leaving a partial file in the customer home.
The panel also passed snapshot creation, browsing, selected file and WEB restores, deletion and foreign-reseller denial with a Restic repository on a separate SFTP server in the lab.

Backups use Hestia's configured backup system. Remote archives can be fetched for download, and supported remote backups can be restored through Hestia's native queue.
On hosts where AppArmor confines the native FTP client, ensure it can read Hestia's backup directory and verify that an FTP archive reaches the remote host. Hestia can list a remote backup even when its FTP upload fails.
Database exports run as jobs using Hestia's native SQL dump command. They require private mount namespace support from `unshare` and `mount`. Completed gzip files are kept in private addon state for one hour and removed on the next status check or uninstall. The database view links to the available phpMyAdmin or phpPgAdmin login.

For externally hosted DNS, the MAIL view shows suggested mail, webmail, MX, SPF, DMARC and native DKIM records for each customer domain.
Resellers can choose or change a DKIM selector. Changing it regenerates the key, so external DNS records must be updated. An interrupted change can be resumed from the reseller dashboard; uninstall waits until it is recovered.
MAIL antivirus requires a working Hestia mail scanner; enabling the domain setting does not install or configure ClamAV and Exim. The scanner needs read access to Exim's message scan directory.
Signed DNS zones show their public DS and DNSKEY records for registrar setup.

The file view uploads files in 1 MiB chunks (up to 4 GiB per file) without changing Hestia's PHP limits. Completed uploads are removed from temporary storage immediately; abandoned uploads are pruned on a later upload after one hour of inactivity or during uninstall.
Folders with up to 100,000 entries are shown in pages of 200.
Image previews accept PNG, JPEG, GIF and WebP files up to 16 MiB after checking their file signatures.
The Files view creates UTF-8 text files without replacing an existing name.
It searches the selected folder and its subfolders without following symlinks, with 100 results per page and bounded scanning.
File, backup and SQL export downloads support HTTP byte ranges so interrupted transfers can resume.
It also copies folders without exposing a partial destination and requires the exact path to delete a folder with all its contents.
ZIP creation and extraction support up to 4 GiB of file content, with checks on entry count, nesting, file types and expansion size.
ZIP operations run as jobs; the Files view shows their status without changing Hestia's web server timeouts.
Interrupted ZIP jobs are checked on the next status request; install and uninstall remove their abandoned temporary files after the worker stops.

The source is licensed under GPL-3.0-or-later. To run the local unit checks:

```sh
python3 -m unittest discover -s tests -p 'test_*.py' -v
```
