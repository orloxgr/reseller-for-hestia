#!/usr/bin/env python3
"""Privileged, narrow reseller operations for the Hestia panel route."""

from __future__ import annotations

from contextlib import contextmanager
import gzip
import hashlib
import hmac
import json
import ipaddress
from datetime import date
import os
from pathlib import Path
import pwd
import re
import secrets
import select
import shlex
import signal
import shutil
import sqlite3
import stat
import subprocess
import socket
import sys
import tempfile
import time
from urllib.parse import urlsplit

if os.name == 'posix':
    import fcntl


HESTIA = Path('/usr/local/hestia')
STATE = Path('/var/lib/reseller-for-hestia')
ACTIVE = Path('/opt/reseller-for-hestia')
FILEGATOR_ROUTES = Path('/usr/local/hestia/web/plugins/reseller/fm')
FILEGATOR_TMP = Path('/var/cache/reseller-for-hestia-fm')
PMA_SSO = Path('/usr/share/phpmyadmin/hestia-sso.php')
USER = re.compile(r'^[A-Za-z](?:[A-Za-z0-9_-]{0,28}[A-Za-z0-9])?$')
PACKAGE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,62}[A-Za-z0-9])?$')
DOMAIN = re.compile(r'^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
LOCAL = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?$')
DBNAME = re.compile(r'^[A-Za-z0-9_]{1,63}$')
FTP_SUFFIX = re.compile(r'^[a-z][a-z0-9_-]{0,15}$')
SMTP_HOST = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,64}[A-Za-z0-9]$')
SMTP_USER = re.compile(r'^(?:[A-Za-z0-9._-]+|[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}|[A-Za-z0-9._%+-]+[/\\][A-Za-z0-9._%+-]+)$')
DNS_RECORD_TYPES = ('A', 'AAAA', 'CAA', 'CNAME', 'DNSKEY', 'DS', 'IPSECKEY',
                    'KEY', 'MX', 'NS', 'PTR', 'SPF', 'SRV', 'TLSA', 'TXT')
ARCHIVE_ACTIONS = ('fs-archive-create', 'fs-archive-extract')
BATCH_ACTIONS = ('fs-batch-copy', 'fs-batch-move', 'fs-batch-delete')
FILE_JOB_ACTIONS = (*ARCHIVE_ACTIONS, *BATCH_ACTIONS)
MAX_SELECTED_FILES = 200
ARCHIVE_ID = re.compile(r'^[a-f0-9]{32}$')
RESTIC_ID = re.compile(r'^[a-f0-9]{64}$')
RESOURCE_FIELDS = {
    'web': ('IP', 'BACKEND', 'SSL', 'SUSPENDED', 'ALIAS', 'REDIRECT', 'REDIRECT_CODE',
            'STATS', 'FTP_USER', 'LETSENCRYPT', 'U_DISK', 'U_BANDWIDTH'),
    'web-domain': ('IP', 'DOCUMENT_ROOT', 'TPL', 'BACKEND', 'ALIAS', 'STATS', 'STATS_USER', 'SSL',
                   'SSL_FORCE', 'SSL_HSTS', 'LETSENCRYPT', 'FTP_USER', 'FTP_PATH',
                   'REDIRECT', 'REDIRECT_CODE', 'PROXY', 'PROXY_EXT', 'FASTCGI_CACHE',
                   'FASTCGI_DURATION',
                   'CUSTOM_DOCROOT',
                   'SUSPENDED'),
    'dns': ('IP', 'RECORDS', 'SUSPENDED'),
    'dns-domain': ('IP', 'TPL', 'TTL', 'EXP', 'SOA', 'SERIAL', 'DNSSEC', 'RECORDS', 'SUSPENDED'),
    'dns-records': ('RECORD', 'TYPE', 'VALUE', 'PRIORITY', 'TTL', 'SUSPENDED'),
    'mail': ('ACCOUNTS', 'SUSPENDED', 'U_DISK', 'WEBMAIL'),
    'mail-domain': ('ANTIVIRUS', 'ANTISPAM', 'DKIM', 'DKIM_SELECTOR', 'CATCHALL',
                    'ACCOUNTS', 'RATE_LIMIT', 'REJECT', 'U_DISK', 'SSL', 'LETSENCRYPT',
                    'WEBMAIL', 'WEBMAIL_ALIAS', 'U_SMTP_RELAY', 'U_SMTP_RELAY_HOST',
                    'U_SMTP_RELAY_PORT', 'U_SMTP_RELAY_USERNAME', 'SUSPENDED'),
    'mail-accounts': ('QUOTA', 'SUSPENDED', 'ALIAS', 'FWD', 'FWD_ONLY', 'AUTOREPLY',
                      'U_DISK', 'WEBMAIL'),
    'db': ('TYPE', 'HOST', 'CHARSET', 'DBUSER', 'SUSPENDED', 'U_DISK'),
    'backup': ('TYPE', 'SIZE', 'DATE', 'WEB', 'DNS', 'MAIL', 'DB', 'CRON'),
}
CUSTOMER_FEEDS = {
    'stats': ('v-list-user-stats', ('TIME', 'PACKAGE', 'IP_OWNED', 'DISK_QUOTA',
              'U_DISK', 'U_DISK_DIRS', 'U_DISK_WEB', 'U_DISK_MAIL', 'U_DISK_DB',
              'BANDWIDTH', 'U_BANDWIDTH', 'U_WEB_DOMAINS', 'U_WEB_SSL',
              'U_WEB_ALIASES', 'U_DNS_DOMAINS', 'U_DNS_RECORDS', 'U_MAIL_DOMAINS',
              'U_MAIL_DKIM', 'U_MAIL_ACCOUNTS', 'U_DATABASES', 'U_CRON_JOBS',
              'U_BACKUPS')),
    'history': ('v-list-user-log', ('DATE', 'TIME', 'LEVEL', 'CATEGORY', 'MESSAGE')),
    'logins': ('v-list-user-auth-log', ('DATE', 'TIME', 'IP', 'ACTION', 'STATUS',
               'USER_AGENT', 'ACTIVE')),
    'notifications': ('v-list-user-notifications', ('TOPIC', 'NOTICE', 'TYPE',
                      'ACK', 'PRIORITY', 'TIME', 'DATE')),
}
CONF_LINE = re.compile(r"^([A-Z_]+)='([^']*)'$", re.M)


class Refused(Exception):
    pass


def identifier(value, pattern, label):
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise Refused(f'Invalid {label}.')
    return value


def download_range(value, size):
    if value is None:
        return 0, size
    if not isinstance(value, str) or len(value) > 80:
        raise Refused('Invalid download range.')
    match = re.fullmatch(r'bytes=([0-9]*)-([0-9]*)', value)
    if match is None or (not match[1] and not match[2]) or size == 0:
        raise Refused('Invalid download range.')
    if match[1]:
        start = int(match[1])
        end = min(int(match[2]), size - 1) if match[2] else size - 1
        if start >= size or end < start:
            raise Refused('Invalid download range.')
    else:
        suffix = int(match[2])
        if suffix == 0:
            raise Refused('Invalid download range.')
        start = max(0, size - suffix)
        end = size - 1
    return start, end - start + 1


def file_path(value):
    if not isinstance(value, str) or not value or len(value.encode('utf-8')) > 4096 or value.startswith('/'):
        raise Refused('Invalid file path.')
    parts = value.split('/')
    if any(part in ('', '.', '..') or len(part.encode('utf-8')) > 255 or
           any(ord(char) < 32 or ord(char) == 127 for char in part) for part in parts):
        raise Refused('Invalid file path.')
    return value


@contextmanager
def runtime_lock():
    fd = os.open(STATE / '.operation-lock', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise Refused('Addon operation lock is unavailable.')
        fcntl.flock(fd, fcntl.LOCK_SH)
        marker = STATE / '.addon-owner'
        if (marker.is_symlink() or not marker.is_file() or
            marker.read_text(encoding='ascii').strip() != 'reseller-for-hestia' or
            not ACTIVE.is_symlink()):
            raise Refused('Addon is no longer installed.')
        yield fd
    finally:
        os.close(fd)


class Service:
    def __init__(self, hestia=HESTIA, state=STATE, runner=None, identity=None):
        self.hestia = Path(hestia)
        self.state = Path(state)
        self.runner = runner or self._run
        self.identity = identity or self._identity
        self.db = None
        self.runtime_lock_fd = None
        self.customer_change_lock_fd = None
        self.log_root = Path('/var/log')

    def _run(self, *args, env=None):
        multi_step_command = args[0] in (
            'v-change-web-domain-ip', 'v-change-dns-domain-ip', 'v-rebuild-mail-domain',
            'v-delete-mail-domain-dkim', 'v-add-mail-domain-dkim')
        inherited_lock = (self.runtime_lock_fd,) if (multi_step_command and
                                                       self.runtime_lock_fd is not None) else ()
        if multi_step_command and self.customer_change_lock_fd is not None:
            inherited_lock += (self.customer_change_lock_fd,)
        result = subprocess.run(
            [str(self.hestia / 'bin' / args[0]), *args[1:]],
            capture_output=True, text=True, timeout=180, check=False, pass_fds=inherited_lock,
            env=env,
        )
        if result.returncode:
            raise Refused('Hestia refused the operation. Check its action log.')
        return result.stdout

    def _identity(self, username):
        path = self.hestia / 'data/users' / username / 'user.conf'
        if path.is_symlink() or not path.is_file():
            raise Refused('Hestia account is unavailable.')
        fields = dict(CONF_LINE.findall(path.read_text(encoding='utf-8')))
        if not fields.get('DATE') or not fields.get('TIME') or fields.get('ROLE') not in ('user', 'admin'):
            raise Refused('Hestia account metadata is incomplete.')
        try:
            system_user = pwd.getpwnam(username)
        except KeyError as exc:
            raise Refused('System account is unavailable.') from exc
        home = Path(system_user.pw_dir)
        if home.is_symlink() or not home.is_dir():
            raise Refused('Account home is unavailable.')
        home_stat = home.stat()
        # Hestia normally keeps the top-level home owned by root; hosted
        # content beneath it belongs to the account user.
        if home_stat.st_uid not in (0, system_user.pw_uid):
            raise Refused('Account home owner is unexpected.')
        return f"{system_user.pw_uid}:{home_stat.st_dev}:{home_stat.st_ino}:{fields['DATE']}:{fields['TIME']}", fields

    def connect(self):
        if self.state.is_symlink():
            raise Refused('Invalid addon state directory.')
        self.state.mkdir(mode=0o700, parents=True, exist_ok=True)
        os.chmod(self.state, 0o700)
        path = self.state / 'state.sqlite3'
        if path.is_symlink():
            raise Refused('Invalid addon database.')
        self.db = sqlite3.connect(path, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA foreign_keys=ON')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS resellers (
                username TEXT PRIMARY KEY,
                identity TEXT NOT NULL,
                allowed_packages TEXT NOT NULL,
                max_users INTEGER NOT NULL CHECK(max_users > 0)
            );
            CREATE TABLE IF NOT EXISTS customers (
                username TEXT PRIMARY KEY,
                reseller TEXT NOT NULL REFERENCES resellers(username),
                identity TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS operations (
                username TEXT PRIMARY KEY,
                kind TEXT NOT NULL CHECK(kind IN ('create-reseller', 'create-customer', 'delete-customer')),
                reseller TEXT NOT NULL,
                payload TEXT NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS web_ip_changes (
                customer TEXT PRIMARY KEY,
                reseller TEXT NOT NULL,
                identity TEXT NOT NULL,
                domain TEXT NOT NULL,
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                public TEXT NOT NULL,
                aliases TEXT NOT NULL,
                zones TEXT NOT NULL,
                mail INTEGER NOT NULL CHECK(mail IN (0, 1)),
                status TEXT NOT NULL CHECK(status IN ('running', 'failed')),
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS mail_dkim_changes (
                customer TEXT PRIMARY KEY,
                reseller TEXT NOT NULL,
                identity TEXT NOT NULL,
                domain TEXT NOT NULL,
                source TEXT NOT NULL,
                target TEXT NOT NULL,
                local_dns INTEGER NOT NULL CHECK(local_dns IN (0, 1)),
                status TEXT NOT NULL CHECK(status IN ('running', 'failed')),
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS uploads (
                id TEXT PRIMARY KEY,
                reseller TEXT NOT NULL,
                customer TEXT NOT NULL,
                identity TEXT NOT NULL,
                path TEXT NOT NULL,
                size INTEGER NOT NULL,
                received INTEGER NOT NULL DEFAULT 0,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS archive_jobs (
                id TEXT PRIMARY KEY,
                reseller TEXT NOT NULL,
                customer TEXT NOT NULL,
                identity TEXT NOT NULL,
                action TEXT NOT NULL CHECK(action IN ('fs-archive-create', 'fs-archive-extract',
                                                     'fs-batch-copy', 'fs-batch-move', 'fs-batch-delete')),
                path TEXT NOT NULL,
                destination TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'done', 'failed')),
                message TEXT NOT NULL DEFAULT '',
                pid INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                paths_json TEXT
            );
            CREATE TABLE IF NOT EXISTS database_export_jobs (
                id TEXT PRIMARY KEY,
                reseller TEXT NOT NULL,
                customer TEXT NOT NULL,
                identity TEXT NOT NULL,
                database_name TEXT NOT NULL,
                db_type TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'done', 'failed')),
                message TEXT NOT NULL DEFAULT '',
                pid INTEGER,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL,
                backup_folder TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS terminal_sessions (
                id TEXT PRIMARY KEY,
                reseller TEXT NOT NULL,
                customer TEXT NOT NULL UNIQUE,
                identity TEXT NOT NULL,
                pid INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
        ''')
        export_columns = {row['name'] for row in self.db.execute('PRAGMA table_info(database_export_jobs)')}
        if 'backup_folder' not in export_columns:
            self.db.execute("ALTER TABLE database_export_jobs ADD COLUMN backup_folder TEXT NOT NULL DEFAULT ''")
        archive_columns = {row['name'] for row in self.db.execute('PRAGMA table_info(archive_jobs)')}
        if 'paths_json' not in archive_columns:
            self.db.execute('ALTER TABLE archive_jobs ADD COLUMN paths_json TEXT')
        archive_schema = self.db.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='archive_jobs'").fetchone()['sql']
        if 'fs-batch-copy' not in archive_schema:
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.db.execute('''CREATE TABLE archive_jobs_upgrade (
                    id TEXT PRIMARY KEY, reseller TEXT NOT NULL, customer TEXT NOT NULL,
                    identity TEXT NOT NULL,
                    action TEXT NOT NULL CHECK(action IN ('fs-archive-create', 'fs-archive-extract',
                                                         'fs-batch-copy', 'fs-batch-move', 'fs-batch-delete')),
                    path TEXT NOT NULL, destination TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status IN ('queued', 'running', 'done', 'failed')),
                    message TEXT NOT NULL DEFAULT '', pid INTEGER,
                    created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL, paths_json TEXT
                )''')
                self.db.execute('INSERT INTO archive_jobs_upgrade '
                                '(id,reseller,customer,identity,action,path,destination,status,message,pid,created_at,updated_at,paths_json) '
                                'SELECT id,reseller,customer,identity,action,path,destination,status,message,pid,created_at,updated_at,paths_json '
                                'FROM archive_jobs')
                self.db.execute('DROP TABLE archive_jobs')
                self.db.execute('ALTER TABLE archive_jobs_upgrade RENAME TO archive_jobs')
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
        os.chmod(path, 0o600)

    def account(self, username, role=None):
        username = identifier(username, USER, 'username')
        identity, fields = self.identity(username)
        if role and fields['ROLE'] != role:
            raise Refused('Unexpected Hestia account role.')
        return identity, fields

    def actor(self, username):
        identity, fields = self.account(username)
        if fields['ROLE'] == 'admin':
            return 'admin', None
        if fields.get('SUSPENDED') == 'yes':
            raise Refused('Reseller account is suspended.')
        record = self.db.execute('SELECT * FROM resellers WHERE username=?', (username,)).fetchone()
        if not record or record['identity'] != identity:
            raise Refused('Reseller access is unavailable.')
        return 'reseller', record

    def package(self, name):
        name = identifier(name, PACKAGE, 'package')
        path = self.hestia / 'data/packages' / (name + '.pkg')
        if path.is_symlink() or not path.is_file():
            raise Refused('Package does not exist in Hestia.')
        return name

    def packages(self):
        folder = self.hestia / 'data/packages'
        return sorted(p.stem for p in folder.glob('*.pkg') if PACKAGE.fullmatch(p.stem) and not p.is_symlink())

    def services(self):
        path = self.hestia / 'conf/hestia.conf'
        fields = dict(CONF_LINE.findall(path.read_text(encoding='utf-8'))) if path.is_file() else {}
        available = {name: fields.get(key) not in (None, '', 'no') for name, key in (
            ('web', 'WEB_SYSTEM'), ('proxy', 'PROXY_SYSTEM'), ('dns', 'DNS_SYSTEM'), ('mail', 'MAIL_SYSTEM'),
            ('db', 'DB_SYSTEM'), ('cron', 'CRON_SYSTEM'), ('backup', 'BACKUP_SYSTEM'))}
        available['files'] = fields.get('FILE_MANAGER') == 'true'
        return available

    @staticmethod
    def _domain_capacity(fields, kind):
        limit = fields.get(kind + '_DOMAINS')
        used = fields.get('U_' + kind + '_DOMAINS')
        if limit == 'unlimited':
            return True
        if isinstance(limit, str) and limit.isdecimal() and isinstance(used, str) and used.isdecimal():
            return int(used) < int(limit)
        raise Refused('Customer domain package limit is unavailable.')

    def reseller(self, username):
        username = identifier(username, USER, 'reseller')
        record = self.db.execute('SELECT * FROM resellers WHERE username=?', (username,)).fetchone()
        if not record:
            raise Refused('Reseller does not exist.')
        identity, _ = self.account(username, 'user')
        if identity != record['identity']:
            raise Refused('Reseller account identity changed.')
        return record

    def customer(self, username, reseller):
        username = identifier(username, USER, 'customer')
        row = self.db.execute('SELECT * FROM customers WHERE username=? AND reseller=?', (username, reseller)).fetchone()
        if not row:
            raise Refused('Customer does not belong to this reseller.')
        pending = self._pending(username)
        if pending and pending['kind'] == 'delete-customer':
            raise Refused('Customer deletion needs administrator review.')
        if self.db.execute('SELECT 1 FROM web_ip_changes WHERE customer=?',
                           (username,)).fetchone():
            raise Refused('WEB IP change needs recovery before using this customer.')
        if self.db.execute('SELECT 1 FROM mail_dkim_changes WHERE customer=?',
                           (username,)).fetchone():
            raise Refused('DKIM selector change needs recovery before using this customer.')
        identity, fields = self.account(username, 'user')
        if identity != row['identity']:
            raise Refused('Customer account identity changed.')
        return fields

    def file_manager_access(self, actor, request, create_route=False):
        username = identifier(request.get('customer'), USER, 'customer')
        fields = self.customer(username, actor)
        if not self.services()['files']:
            raise Refused('Hestia File Manager is disabled.')
        if fields.get('SUSPENDED') == 'yes':
            raise Refused('Customer account is suspended.')
        ownership = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                    (username, actor)).fetchone()
        if ownership is None:
            raise Refused('Customer does not belong to this reseller.')
        tmp_root = FILEGATOR_TMP
        root_info = tmp_root.lstat()
        marker = tmp_root / '.addon-owner'
        marker_info = marker.lstat()
        if (not stat.S_ISDIR(root_info.st_mode) or root_info.st_uid != 0 or
                stat.S_IMODE(root_info.st_mode) != 0o711 or
                not stat.S_ISREG(marker_info.st_mode) or marker_info.st_uid != 0 or
                marker_info.st_nlink != 1 or
                marker.read_text(encoding='utf-8') not in
                ('reseller-for-hestia\n', 'reseller-for-hestia\nmanifest-v1\n')):
            raise Refused('File manager temporary storage changed.')
        identity = ownership['identity']
        label = hashlib.sha256((actor + '\0' + username + '\0' + identity).encode()).hexdigest()
        tmp_leaf = tmp_root / label
        web_account = pwd.getpwnam('hestiaweb')
        try:
            tmp_leaf.mkdir(mode=0o700)
            os.chown(tmp_leaf, web_account.pw_uid, web_account.pw_gid)
            os.chmod(tmp_leaf, 0o700)
        except FileExistsError:
            pass
        leaf_info = tmp_leaf.lstat()
        if (not stat.S_ISDIR(leaf_info.st_mode) or leaf_info.st_uid != web_account.pw_uid or
                stat.S_IMODE(leaf_info.st_mode) != 0o700):
            raise Refused('File manager temporary storage changed.')
        if create_route:
            _, account, home_fd = self._file_context(actor, dict(customer=username))
            try:
                created_ssh = False
                try:
                    os.mkdir('.ssh', mode=0o700, dir_fd=home_fd)
                    created_ssh = True
                except FileExistsError:
                    pass
                if created_ssh:
                    try:
                        ssh_fd = os.open('.ssh', os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                                         dir_fd=home_fd)
                        try:
                            os.fchown(ssh_fd, account.pw_uid, account.pw_gid)
                            os.fchmod(ssh_fd, 0o700)
                        finally:
                            os.close(ssh_fd)
                    except Exception:
                        try:
                            os.rmdir('.ssh', dir_fd=home_fd)
                        except OSError:
                            pass
                        raise
            finally:
                os.close(home_fd)
            root = FILEGATOR_ROUTES
            panel_route = root.parent
            if (panel_route.is_symlink() or not panel_route.is_dir() or
                    (panel_route / '.addon-owner').read_text(encoding='utf-8') not in
                    ('reseller-for-hestia\n', 'reseller-for-hestia\nmanifest-v1\n')):
                raise Refused('Addon panel route changed.')
            if root.is_symlink():
                raise Refused('File manager route changed.')
            root.mkdir(mode=0o755, exist_ok=True)
            root_info = root.stat()
            if not root.is_dir() or root_info.st_uid != 0 or root_info.st_mode & 0o022:
                raise Refused('File manager route changed.')
            route = root / username
            if route.is_symlink():
                raise Refused('Customer file manager route changed.')
            route.mkdir(mode=0o755, exist_ok=True)
            route_info = route.stat()
            if not route.is_dir() or route_info.st_uid != 0 or route_info.st_mode & 0o022:
                raise Refused('Customer file manager route changed.')
            entry = route / 'index.php'
            if not entry.is_symlink() and (entry.exists() or any(route.iterdir())):
                raise Refused('Customer file manager route changed.')
            if not entry.is_symlink():
                entry.symlink_to('../../index.php')
            if os.readlink(entry) != '../../index.php' or set(route.iterdir()) != {entry}:
                raise Refused('Customer file manager route changed.')
        return dict(customer=username, url='/plugins/reseller/fm/' + username + '/',
                    tmp_path=str(tmp_leaf) + '/')

    def _retire_file_manager_context(self, actor, username, identity, remove_route=False):
        """Remove only the FileGator cache and route owned by this customer context."""
        label = hashlib.sha256((actor + '\0' + username + '\0' + identity).encode()).hexdigest()
        root = FILEGATOR_TMP
        if root.exists() or root.is_symlink():
            info = root.lstat()
            marker = root / '.addon-owner'
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                    stat.S_IMODE(info.st_mode) != 0o711 or marker.is_symlink() or
                    not marker.is_file() or marker.read_text(encoding='utf-8') not in
                    ('reseller-for-hestia\n', 'reseller-for-hestia\nmanifest-v1\n')):
                raise Refused('File manager temporary storage changed.')
            leaf = root / label
            if leaf.exists() or leaf.is_symlink():
                web_uid = pwd.getpwnam('hestiaweb').pw_uid
                info = leaf.lstat()
                if (not stat.S_ISDIR(info.st_mode) or info.st_uid != web_uid or
                        stat.S_IMODE(info.st_mode) != 0o700):
                    raise Refused('Customer file manager storage changed.')
                contents = list(leaf.iterdir())
                for item in contents:
                    info = item.lstat()
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != web_uid or
                            info.st_nlink != 1):
                        raise Refused('Customer file manager storage changed.')
                for item in contents:
                    item.unlink()
                leaf.rmdir()
        if not remove_route:
            return
        routes = FILEGATOR_ROUTES
        if not routes.exists() and not routes.is_symlink():
            return
        info = routes.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Refused('File manager route changed.')
        route = routes / username
        if route.exists() or route.is_symlink():
            info = route.lstat()
            entry = route / 'index.php'
            if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022 or
                    set(route.iterdir()) != {entry} or not entry.is_symlink() or
                    os.readlink(entry) != '../../index.php'):
                raise Refused('Customer file manager route changed.')
            entry.unlink()
            route.rmdir()
        if not any(routes.iterdir()):
            routes.rmdir()

    def _terminal_folder(self):
        folder = self.state / 'terminals'
        if folder.is_symlink():
            raise Refused('Terminal state directory is unavailable.')
        folder.mkdir(mode=0o700, exist_ok=True)
        info = folder.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
            raise Refused('Terminal state directory is unavailable.')
        return folder

    def _terminal_path(self, terminal_id):
        return self._terminal_folder() / (identifier(terminal_id, ARCHIVE_ID, 'terminal session') + '.sock')

    def _terminal_alive(self, row):
        pid = row['pid']
        if type(pid) is not int or pid <= 0:
            return False
        try:
            expected_uid = int(row['identity'].split(':', 1)[0])
            process = Path('/proc') / str(pid)
            return (process.stat().st_uid == expected_uid and
                    b'terminal_worker.py\x00' + row['id'].encode('ascii') + b'\x00' in
                    (process / 'cmdline').read_bytes())
        except (OSError, ValueError, KeyError):
            return False

    def _terminal_request(self, row, payload):
        path = self._terminal_path(row['id'])
        try:
            info = path.lstat()
        except FileNotFoundError as exc:
            raise Refused('Terminal session is unavailable.') from exc
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
            raise Refused('Terminal socket needs administrator review.')
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as peer:
            peer.settimeout(3)
            try:
                peer.connect(str(path))
                peer.sendall(json.dumps(payload, separators=(',', ':')).encode('utf-8') + b'\n')
                answer = bytearray()
                while len(answer) <= 65536 and not answer.endswith(b'\n'):
                    chunk = peer.recv(8192)
                    if not chunk:
                        break
                    answer.extend(chunk)
            except (OSError, socket.timeout) as exc:
                raise Refused('Terminal worker is unavailable.') from exc
        if len(answer) > 65536 or not answer.endswith(b'\n'):
            raise Refused('Terminal worker response is invalid.')
        try:
            result = json.loads(answer)
        except (UnicodeError, ValueError) as exc:
            raise Refused('Terminal worker response is invalid.') from exc
        if not isinstance(result, dict) or result.get('ok') is not True:
            raise Refused('Terminal worker refused the request.')
        return result

    def _terminal_remove(self, row):
        path = self._terminal_path(row['id'])
        try:
            info = path.lstat()
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
                raise Refused('Terminal socket needs administrator review.')
            path.unlink()
        self.db.execute('DELETE FROM terminal_sessions WHERE id=?', (row['id'],))

    def _terminal_close(self, row):
        if self._terminal_alive(row):
            try:
                self._terminal_request(row, {'action': 'close'})
            except Refused:
                os.kill(row['pid'], signal.SIGTERM)
            for _ in range(40):
                if not self._terminal_alive(row):
                    break
                time.sleep(.05)
            if self._terminal_alive(row):
                raise Refused('Terminal worker is still running; retry after it exits.')
        self._terminal_remove(row)

    def _terminal_reconcile(self):
        for row in self.db.execute('SELECT * FROM terminal_sessions').fetchall():
            if not self._terminal_alive(row):
                self._terminal_remove(row)

    def _terminal_close_customer(self, username):
        for row in self.db.execute('SELECT * FROM terminal_sessions WHERE customer=?',
                                   (username,)).fetchall():
            self._terminal_close(row)

    def _terminal_policy(self, username, fields, *, check_catalog=False):
        if fields.get('SUSPENDED') == 'yes':
            raise Refused('Suspended customer cannot use Web Terminal.')
        config_path = self.hestia / 'conf/hestia.conf'
        if config_path.is_symlink() or not config_path.is_file():
            raise Refused('Hestia Web Terminal configuration is unavailable.')
        config = dict(CONF_LINE.findall(config_path.read_text(encoding='utf-8')))
        if config.get('WEB_TERMINAL') != 'true':
            raise Refused('Hestia Web Terminal is disabled by the administrator.')
        try:
            account = pwd.getpwnam(username)
        except KeyError as exc:
            raise Refused('Customer system account is unavailable.') from exc
        shell = account.pw_shell
        if (fields.get('SHELL') == 'nologin' or not isinstance(shell, str) or
            not shell.startswith('/') or shell.endswith('/nologin') or
            not os.access(shell, os.X_OK)):
            raise Refused('Customer has no available login shell.')
        if check_catalog and Path(shell).name not in self._options_cli('v-list-sys-shells'):
            raise Refused('Customer shell is not in Hestia allowed shells.')
        return account

    def _terminal_start(self, actor, username, fields):
        # Serialize starts across independent panel requests. The worker must
        # never be left running after a competing request wins the same slot.
        self.db.execute('BEGIN IMMEDIATE')
        try:
            result = self._terminal_start_locked(actor, username, fields)
            self.db.execute('COMMIT')
            return result
        except Exception:
            self.db.execute('ROLLBACK')
            raise

    def _terminal_start_locked(self, actor, username, fields):
        account = self._terminal_policy(username, fields, check_catalog=True)
        self._terminal_reconcile()
        active = self.db.execute('SELECT * FROM terminal_sessions WHERE reseller=? AND customer=?',
                                 (actor, username)).fetchone()
        if active:
            return dict(customer=username, available=True, terminal_id=active['id'])
        count = self.db.execute('SELECT COUNT(*) FROM terminal_sessions').fetchone()[0]
        if count >= 4:
            raise Refused('Terminal workers are busy. Close another session first.')
        _, account, home_fd = self._file_context(actor, dict(customer=username))
        terminal_id = secrets.token_hex(16)
        path = self._terminal_path(terminal_id)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        process = None
        try:
            listener.bind(str(path))
            os.chmod(path, 0o600)
            listener.listen(4)

            def drop_privileges():
                os.fchdir(home_fd)
                os.initgroups(username, account.pw_gid)
                os.setgid(account.pw_gid)
                os.setuid(account.pw_uid)
                os.close(home_fd)

            passed = [listener.fileno(), home_fd]
            if self.runtime_lock_fd is not None:
                passed.append(self.runtime_lock_fd)
            process = subprocess.Popen(['/usr/bin/python3', '-I',
                                        str(ACTIVE / 'src/terminal_worker.py'),
                                        terminal_id, str(listener.fileno()), username,
                                        account.pw_shell, account.pw_dir],
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, start_new_session=True,
                                       close_fds=True, pass_fds=tuple(passed),
                                       preexec_fn=drop_privileges)
            ready, _, _ = select.select([process.stdout], [], [], 10)
            if not ready or process.stdout.readline() != b'READY\n' or process.poll() is not None:
                raise Refused('Customer terminal did not start.')
            self.customer(username, actor)
            identity = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                       (username, actor)).fetchone()['identity']
            self.db.execute('INSERT INTO terminal_sessions VALUES (?,?,?,?,?,?)',
                            (terminal_id, actor, username, identity, process.pid, int(time.time())))
            return dict(customer=username, available=True, terminal_id=terminal_id)
        except Exception:
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)
            path.unlink(missing_ok=True)
            raise
        finally:
            if process is not None and process.stdout is not None:
                process.stdout.close()
            listener.close()
            os.close(home_fd)

    def terminal(self, actor, request):
        action = request.get('action')
        username = identifier(request.get('customer'), USER, 'customer')
        self._terminal_reconcile()
        row = None
        if action in ('terminal-status', 'terminal-open'):
            row = self.db.execute('SELECT * FROM terminal_sessions WHERE reseller=? AND customer=?',
                                  (actor, username)).fetchone()
        else:
            terminal_id = identifier(request.get('terminal_id'), ARCHIVE_ID, 'terminal session')
            row = self.db.execute('SELECT * FROM terminal_sessions WHERE id=? AND reseller=? AND customer=?',
                                  (terminal_id, actor, username)).fetchone()
            if not row:
                raise Refused('Terminal session does not belong to this customer.')
        try:
            fields = self.customer(username, actor)
            self._terminal_policy(username, fields)
        except Refused:
            if row is not None:
                self._terminal_close(row)
            raise
        if action == 'terminal-status':
            return dict(customer=username, available=True,
                        terminal_id=row['id'] if row else '')
        if action == 'terminal-open':
            return self._terminal_start(actor, username, fields)
        if action == 'terminal-close':
            self._terminal_close(row)
            return dict(customer=username, closed=True)
        if action == 'terminal-read':
            cursor = request.get('cursor')
            if type(cursor) is not int or cursor < 0 or cursor > 10**12:
                raise Refused('Invalid terminal cursor.')
            result = self._terminal_request(row, dict(action='read', cursor=cursor))
            return dict(customer=username, terminal_id=row['id'], output=result['output'],
                        cursor=result['cursor'], lost=result['lost'], done=result['done'])
        if action == 'terminal-write':
            data = request.get('data')
            if not isinstance(data, str) or len(data.encode('utf-8')) > 4096:
                raise Refused('Invalid terminal input.')
            self._terminal_request(row, dict(action='write', data=data))
            return dict(customer=username, terminal_id=row['id'])
        if action == 'terminal-resize':
            rows, cols = request.get('rows'), request.get('cols')
            if (type(rows) is not int or type(cols) is not int or
                not 10 <= rows <= 200 or not 20 <= cols <= 300):
                raise Refused('Invalid terminal size.')
            self._terminal_request(row, dict(action='resize', rows=rows, cols=cols))
            return dict(customer=username, terminal_id=row['id'])
        raise Refused('Unknown terminal action.')

    def stale_customer_status(self, row):
        """Classify an addon link without granting access to the native account."""
        try:
            identity, fields = self.account(row['username'])
        except Refused:
            return 'missing' if not self._native_present(row['username']) else 'needs_review'
        if fields['ROLE'] != 'user':
            return 'needs_review'
        return 'replaced' if identity != row['identity'] else 'active'

    def detach_stale_customer(self, request):
        """Remove an obsolete ownership link; never alter a native Hestia user."""
        username = identifier(request.get('customer'), USER, 'customer')
        self._confirm(request, username)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            row = self.db.execute('SELECT * FROM customers WHERE username=?', (username,)).fetchone()
            if not row:
                raise Refused('Customer link does not exist.')
            status = self.stale_customer_status(row)
            if status not in ('missing', 'replaced'):
                raise Refused('Customer link needs administrator review or is still active.')
            if (self._pending(username) or
                self.db.execute('SELECT 1 FROM web_ip_changes WHERE customer=?', (username,)).fetchone() or
                self.db.execute('SELECT 1 FROM mail_dkim_changes WHERE customer=?', (username,)).fetchone() or
                self.db.execute('SELECT 1 FROM archive_jobs WHERE customer=?', (username,)).fetchone() or
                self.db.execute('SELECT 1 FROM database_export_jobs WHERE customer=?', (username,)).fetchone()):
                raise Refused('Customer has pending operations or job files that need administrator review.')
            self._terminal_close_customer(username)
            self.db.execute('DELETE FROM customers WHERE username=? AND identity=?',
                            (username, row['identity']))
            self.db.execute('COMMIT')
            return dict(customer=username, native_account_retained=True)
        except Exception:
            self.db.execute('ROLLBACK')
            raise

    def allowed(self, value):
        if not isinstance(value, list) or not value or len(value) > 100:
            raise Refused('Select at least one hosting package.')
        names = sorted(set(self.package(item) for item in value))
        return names

    def cron_schedule(self, request):
        fields = []
        for key in ('minute', 'hour', 'day', 'month', 'weekday'):
            value = request.get(key)
            if not isinstance(value, str) or not (1 <= len(value) <= 64) or not re.fullmatch(r'[0-9*,/\-]+', value):
                raise Refused('Invalid cron schedule.')
            fields.append(value)
        command = request.get('command')
        if not isinstance(command, str) or not (1 <= len(command) <= 2048) or any(ord(char) < 32 for char in command):
            raise Refused('Invalid cron command.')
        return [*fields, command]

    def cron_job(self, request):
        return identifier(request.get('job'), re.compile(r'^[1-9][0-9]{0,8}$'), 'cron job')

    def cron_commands(self, username):
        """Recover command text that Hestia's JSON listing loses while parsing backslashes."""
        path = self.hestia / 'data/users' / username / 'cron.conf'
        if path.is_symlink():
            raise Refused('Customer CRON configuration is unavailable.')
        if not path.exists():
            return {}
        try:
            if not path.is_file() or path.stat().st_size > 8 * 1024 * 1024:
                raise Refused('Customer CRON configuration is unavailable.')
            lines = path.read_text(encoding='utf-8').splitlines()
        except (OSError, UnicodeError) as exc:
            raise Refused('Customer CRON configuration is unavailable.') from exc
        commands = {}
        for line in lines:
            match = re.fullmatch(
                r"JOB='([1-9][0-9]{0,8})' MIN='[^']*' HOUR='[^']*' DAY='[^']*' "
                r"MONTH='[^']*' WDAY='[^']*' CMD='([^']*)' SUSPENDED='(?:yes|no)' "
                r"TIME='[^']*' DATE='[^']*'", line)
            if match is None or match[1] in commands:
                return {}
            commands[match[1]] = match[2].replace('%quote%', "'")
        return commands

    def _secret(self, password, minimum=12):
        if (not isinstance(password, str) or not (minimum <= len(password) <= 256)
                or any(ord(char) < 32 for char in password)):
            raise Refused('Password length or characters are invalid.')
        # Hestia 1.10.10 accepts only its own temporary secret filename shapes.
        path = '/tmp/hst_' + secrets.token_hex(12)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as stream:
                stream.write(password + '\n')
            return path
        except Exception:
            os.unlink(path)
            raise

    def _new_user_input(self, username, password, email, package, name):
        username = identifier(username, USER, 'username')
        package = self.package(package)
        self._password({'password': password})
        if not isinstance(email, str) or len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
            raise Refused('Invalid email address.')
        if not isinstance(name, str) or not (1 <= len(name) <= 100) or any(ord(c) < 32 for c in name):
            raise Refused('Invalid display name.')
        if (self.hestia / 'data/users' / username).exists() or (self.hestia / 'data/users' / username).is_symlink():
            raise Refused('Hestia account already exists.')
        return dict(username=username, email=email, package=package, name=name)

    @contextmanager
    def _user_lifecycle_gate(self):
        """Space native user changes that may restart Hestia's SFTP SSH jail."""
        if os.name != 'posix':
            yield
            return
        path = self.state / '.user-lifecycle.lock'
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'r+', encoding='ascii', newline='\n') as stream:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_nlink != 1 or info.st_size > 80):
                raise Refused('User lifecycle gate is unavailable.')
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            content = stream.read()
            if content:
                match = re.fullmatch(r'# Managed by reseller-for-hestia\n([0-9]{1,14}\.[0-9]{6})\n',
                                     content)
                if match is None:
                    raise Refused('User lifecycle gate changed.')
                deadline = float(match[1])
            else:
                deadline = 0.0
            wait = deadline - time.time()
            if wait > 183:
                raise Refused('User lifecycle gate clock is out of sync.')
            if wait > 0:
                time.sleep(wait)

            def save_deadline(value):
                stream.seek(0)
                stream.write(f'# Managed by reseller-for-hestia\n{value:.6f}\n')
                stream.truncate()
                stream.flush()
                os.fsync(fd)

            # A killed worker leaves a conservative reservation until the native
            # command's 180-second timeout has elapsed. Normal calls shorten it.
            save_deadline(time.time() + 183)
            try:
                yield
            finally:
                save_deadline(time.time() + 3)

    def _new_user(self, username, password, email, package, name):
        fields = self._new_user_input(username, password, email, package, name)
        with self._user_lifecycle_gate():
            secret = self._secret(password)
            try:
                self.runner('v-add-user', username, secret, fields['email'], fields['package'], fields['name'])
            finally:
                Path(secret).unlink(missing_ok=True)
        return self.account(username, 'user')[0]

    def _pending(self, username):
        return self.db.execute('SELECT * FROM operations WHERE username=?', (username,)).fetchone()

    def _native_present(self, username):
        path = self.hestia / 'data/users' / username
        if path.exists() or path.is_symlink():
            return True
        try:
            pwd.getpwnam(username)
        except KeyError:
            return False
        return True

    def _reserve_creation(self, kind, username, reseller, payload):
        if self._pending(username):
            raise Refused('Account creation already needs administrator review.')
        if self.db.execute('SELECT 1 FROM customers WHERE username=? UNION SELECT 1 FROM resellers WHERE username=?',
                           (username, username)).fetchone():
            raise Refused('Account already belongs to this addon.')
        self.db.execute('INSERT INTO operations VALUES (?,?,?,?,?)',
                        (username, kind, reseller, json.dumps(payload), int(time.time())))

    def _created_account(self, username, payload):
        identity, fields = self.account(username, 'user')
        if any(fields.get(key) != payload[value] for key, value in
               (('CONTACT', 'email'), ('NAME', 'name'), ('PACKAGE', 'package'))):
            raise Refused('Hestia account does not match the creation reservation.')
        return identity

    def _finish_creation(self, kind, username, reseller, identity, payload):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            pending = self._pending(username)
            if (not pending or pending['kind'] != kind or pending['reseller'] != reseller
                    or json.loads(pending['payload']) != payload):
                raise Refused('Creation reservation changed.')
            if self._created_account(username, payload) != identity:
                raise Refused('Hestia account identity changed during creation.')
            if kind == 'create-customer':
                owner = self.reseller(reseller)
                if payload['package'] not in json.loads(owner['allowed_packages']):
                    raise Refused('Package approval changed during creation.')
                self.db.execute('INSERT INTO customers VALUES (?,?,?)', (username, reseller, identity))
            else:
                self.db.execute('INSERT INTO resellers VALUES (?,?,?,?)',
                                (username, identity, json.dumps(payload['allowed_packages']),
                                 payload['max_users']))
            self.db.execute('DELETE FROM operations WHERE username=?', (username,))
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise

    def _create_reseller(self, request, username, allowed, max_users):
        fields = self._new_user_input(username, request.get('password'), request.get('email'),
                                      request.get('panel_package'), request.get('name'))
        payload = dict(fields, allowed_packages=allowed, max_users=max_users)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self._reserve_creation('create-reseller', username, '', payload)
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise
        try:
            identity = self._new_user(username, request.get('password'), fields['email'],
                                      fields['package'], fields['name'])
            self._finish_creation('create-reseller', username, '', identity, payload)
        except Exception as exc:
            raise Refused('Reseller creation needs administrator review before retrying this username.') from exc

    def _create_customer(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        fields = self._new_user_input(username, request.get('password'), request.get('email'),
                                      request.get('package'), request.get('name'))
        self.db.execute('BEGIN IMMEDIATE')
        try:
            owner = self.reseller(actor)
            allowed = json.loads(owner['allowed_packages'])
            if fields['package'] not in allowed:
                raise Refused('Package is not allowed for this reseller.')
            count = self.db.execute('SELECT COUNT(*) FROM customers WHERE reseller=?', (actor,)).fetchone()[0]
            pending = self.db.execute("SELECT COUNT(*) FROM operations WHERE kind='create-customer' AND reseller=?",
                                      (actor,)).fetchone()[0]
            if count + pending >= owner['max_users']:
                raise Refused('Customer limit reached.')
            self._reserve_creation('create-customer', username, actor, fields)
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise
        try:
            identity = self._new_user(username, request.get('password'), fields['email'],
                                      fields['package'], fields['name'])
            self._finish_creation('create-customer', username, actor, identity, fields)
        except Exception as exc:
            raise Refused('Customer creation needs administrator review before retrying this username.') from exc
        return dict(customer=username)

    def _finish_deletion(self, username, reseller, identity):
        self.db.execute('BEGIN IMMEDIATE')
        try:
            pending = self._pending(username)
            row = self.db.execute('SELECT * FROM customers WHERE username=? AND reseller=?',
                                  (username, reseller)).fetchone()
            if not pending or pending['kind'] != 'delete-customer' or pending['reseller'] != reseller:
                raise Refused('Deletion reservation changed.')
            if not row or row['identity'] != identity or json.loads(pending['payload'])['identity'] != identity:
                raise Refused('Customer identity changed during deletion.')
            if self._native_present(username):
                raise Refused('Native account is still present. Administrator review required.')
            for job in self.db.execute('SELECT id FROM database_export_jobs WHERE customer=? AND reseller=?',
                                       (username, reseller)).fetchall():
                self._database_export_cleanup(job['id'])
            self._retire_file_manager_context(reseller, username, identity, remove_route=True)
            self.db.execute('DELETE FROM customers WHERE username=? AND reseller=?', (username, reseller))
            self.db.execute('DELETE FROM archive_jobs WHERE customer=? AND reseller=?', (username, reseller))
            self.db.execute('DELETE FROM database_export_jobs WHERE customer=? AND reseller=?',
                            (username, reseller))
            self.db.execute('DELETE FROM operations WHERE username=?', (username,))
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise

    def _delete_customer(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        self._confirm(request, username)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self.reseller(actor)
            self.customer(username, actor)
            self._database_export_reconcile()
            if self._database_export_busy(username):
                raise Refused('Wait for the database export before deleting the account.')
            if self._customer_backup_queued(username):
                raise Refused('Wait for queued Hestia backup tasks before deleting the account.')
            self._terminal_close_customer(username)
            row = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                  (username, actor)).fetchone()
            payload = dict(identity=row['identity'])
            self._reserve_deletion(username, actor, payload)
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise
        try:
            self._prepare_native_domain_deletion(username)
            with self._user_lifecycle_gate():
                self.runner('v-delete-user', username)
            self._finish_deletion(username, actor, payload['identity'])
        except Exception as exc:
            raise Refused('Customer deletion needs administrator review before another action.') from exc
        return dict(customer=username)

    def _reserve_deletion(self, username, reseller, payload):
        if self._pending(username):
            raise Refused('Account operation already needs administrator review.')
        self.db.execute('INSERT INTO operations VALUES (?,?,?,?,?)',
                        (username, 'delete-customer', reseller, json.dumps(payload), int(time.time())))

    def _pending_view(self, reseller=None):
        if reseller is None:
            rows = self.db.execute('SELECT * FROM operations ORDER BY created_at, username')
        else:
            rows = self.db.execute('SELECT * FROM operations WHERE reseller=? ORDER BY created_at, username',
                                   (reseller,))
        operations = []
        for row in rows:
            payload = json.loads(row['payload'])
            try:
                identity, fields = self.account(row['username'], 'user')
                if row['kind'] == 'delete-customer':
                    native = 'matching' if identity == payload['identity'] else 'different'
                else:
                    native = 'matching' if all(fields.get(key) == payload[value] for key, value in
                                               (('CONTACT', 'email'), ('NAME', 'name'), ('PACKAGE', 'package'))) else 'different'
            except Refused:
                native = 'present_unverified' if self._native_present(row['username']) else 'missing'
            operations.append(dict(username=row['username'], kind=row['kind'],
                                   reseller=row['reseller'], package=payload.get('package', ''),
                                   email=payload.get('email', ''), native=native,
                                   created_at=row['created_at']))
        return operations

    def _recover_creation(self, request):
        username = identifier(request.get('username'), USER, 'username')
        self._confirm(request, username)
        mode = request.get('resolution')
        pending = self._pending(username)
        if not pending or pending['kind'] not in ('create-reseller', 'create-customer'):
            raise Refused('Pending creation does not exist.')
        if time.time() - pending['created_at'] < 240:
            raise Refused('Wait for the Hestia creation command to finish before resolving it.')
        payload = json.loads(pending['payload'])
        if mode == 'link':
            identity = self._created_account(username, payload)
            self._finish_creation(pending['kind'], username, pending['reseller'], identity, payload)
            return dict(username=username, resolution='linked')
        if mode == 'clear':
            if self._native_present(username):
                raise Refused('Native or system account still exists. Remove it in Hestia or link it first.')
            self.db.execute('BEGIN IMMEDIATE')
            try:
                current = self._pending(username)
                if not current or dict(current) != dict(pending):
                    raise Refused('Pending creation changed.')
                if self._native_present(username):
                    raise Refused('Native or system account appeared while clearing the reservation.')
                self.db.execute('DELETE FROM operations WHERE username=?', (username,))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            return dict(username=username, resolution='cleared')
        raise Refused('Unknown recovery operation.')

    def _recover_deletion(self, request):
        username = identifier(request.get('username'), USER, 'username')
        self._confirm(request, username)
        mode = request.get('resolution')
        pending = self._pending(username)
        if not pending or pending['kind'] != 'delete-customer':
            raise Refused('Pending deletion does not exist.')
        if time.time() - pending['created_at'] < 240:
            raise Refused('Wait for the Hestia deletion command to finish before resolving it.')
        identity = json.loads(pending['payload'])['identity']
        if mode == 'finish':
            self._finish_deletion(username, pending['reseller'], identity)
            return dict(username=username, resolution='finished')
        if mode == 'cancel':
            current, _ = self.account(username, 'user')
            if current != identity:
                raise Refused('Native account identity changed. Administrator review required.')
            self.db.execute('BEGIN IMMEDIATE')
            try:
                row = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                      (username, pending['reseller'])).fetchone()
                current = self._pending(username)
                if not row or row['identity'] != identity or not current or dict(current) != dict(pending):
                    raise Refused('Deletion reservation changed.')
                if self.account(username, 'user')[0] != identity:
                    raise Refused('Native account identity changed.')
                self.db.execute('DELETE FROM operations WHERE username=?', (username,))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            return dict(username=username, resolution='cancelled')
        raise Refused('Unknown recovery operation.')

    def _json_cli(self, command, *args):
        raw = self.runner(command, *args, 'json')
        try:
            data = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise Refused('Could not read Hestia resource data.') from exc
        if not isinstance(data, dict):
            raise Refused('Unexpected Hestia resource response.')
        return data

    def _customer_feed(self, username, kind):
        command, fields = CUSTOMER_FEEDS[kind]
        raw = self.runner(command, username, 'json')
        try:
            data = json.loads(raw)
        except (TypeError, ValueError) as exc:
            if kind not in ('history', 'logins'):
                raise Refused('Could not read Hestia resource data.') from exc
            data = self._customer_log_fallback(username, kind)
        if not isinstance(data, dict):
            raise Refused('Unexpected Hestia resource response.')
        if len(data) > 10000:
            raise Refused('Customer activity response is too large.')
        rows = {}
        for key, item in data.items():
            if (not isinstance(key, str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,64}', key)
                    or not isinstance(item, dict)):
                raise Refused('Invalid customer activity response.')
            row = {}
            for field in fields:
                value = item.get(field, '')
                if not isinstance(value, str) or len(value) > 8192:
                    raise Refused('Invalid customer activity response.')
                row[field] = value
            rows[key] = row
        return rows

    def _customer_log_fallback(self, username, kind):
        # Hestia 1.10.x builds these JSON responses by interpolating log text.
        # A backslash in a command or browser name can invalidate the JSON.
        filename, expected, limit = (
            ('history.log', ('ID', 'DATE', 'TIME', 'LEVEL', 'CATEGORY', 'MESSAGE'), 300)
            if kind == 'history' else
            ('auth.log', ('DATE', 'TIME', 'IP', 'ACTION', 'STATUS',
                          'USER_AGENT', 'SESSION', 'ACTIVE'), 10))
        path = self.hestia / 'data/users' / username / filename
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
            with os.fdopen(fd, 'rb') as stream:
                info = os.fstat(stream.fileno())
                if (not stat.S_ISREG(info.st_mode) or
                        info.st_uid != os.geteuid() or info.st_nlink != 1):
                    raise Refused('Customer activity log is unavailable.')
                start = max(0, info.st_size - 32 * 1024 * 1024)
                stream.seek(start)
                content = stream.read(32 * 1024 * 1024 + 1)
                if len(content) > 32 * 1024 * 1024:
                    raise Refused('Customer activity log is too large.')
        except OSError as exc:
            raise Refused('Customer activity log is unavailable.') from exc
        if start:
            newline = content.find(b'\n')
            if newline < 0:
                raise Refused('Customer activity log is too large.')
            content = content[newline + 1:]
        lines = content.decode('utf-8', errors='replace').splitlines()[-limit:]
        if start and len(lines) < limit:
            raise Refused('Customer activity log is too large.')
        rows = {}
        for number, line in enumerate(lines, 1):
            if not re.fullmatch(r"[A-Z_]+='[^']*'(?: [A-Z_]+='[^']*')*", line):
                raise Refused('Invalid customer activity response.')
            pairs = re.findall(r"([A-Z_]+)='([^']*)'", line)
            if tuple(key for key, _ in pairs) != expected:
                raise Refused('Invalid customer activity response.')
            values = dict(pairs)
            key = values.pop('ID') if kind == 'history' else str(number)
            rows[key] = values
        return rows

    def _options_cli(self, command, pattern=r'[a-z0-9-]{1,32}'):
        try:
            data = json.loads(self.runner(command, 'json'))
        except (TypeError, ValueError) as exc:
            raise Refused('Could not read Hestia account options.') from exc
        if (not isinstance(data, list) or len(data) > 200 or
                any(not isinstance(value, str) or not re.fullmatch(pattern, value)
                    for value in data)):
            raise Refused('Unexpected Hestia account options.')
        return data

    def _domain(self, value):
        return identifier(value, DOMAIN, 'domain')

    def _dkim_selector(self, value):
        if (not isinstance(value, str) or len(value) > 63 or
                not re.fullmatch(r'[a-z0-9]+(?:-[a-z0-9]+)*', value)):
            raise Refused('Invalid DKIM selector. Use lowercase letters, digits and single internal hyphens.')
        return value

    def _check_dkim_record_available(self, username, domain, selector):
        if not self.services()['dns']:
            return False
        zones = self._resource(username, 'dns')
        if domain not in zones:
            return False
        if not isinstance(zones[domain], dict) or zones[domain].get('SUSPENDED') == 'yes':
            raise Refused('Restore the related DNS zone before changing DKIM.')
        records = self._json_cli('v-list-dns-records', username, domain)
        name = selector + '._domainkey'
        if any(isinstance(item, dict) and str(item.get('RECORD', '')).lower() == name
               for item in records.values()):
            raise Refused('The DKIM selector already has a DNS record in this zone.')
        return True

    def _dkim_selector_applied(self, username, domain, selector, local_dns):
        item = self._mail_domain(username, domain)
        if item.get('DKIM') != 'yes' or item.get('DKIM_SELECTOR') != selector:
            return False
        if not local_dns:
            return True
        records = self._json_cli('v-list-dns-records', username, domain)
        matches = [row for row in records.values() if isinstance(row, dict) and
                   str(row.get('RECORD', '')).lower() == selector + '._domainkey']
        if len(matches) != 1 or matches[0].get('TYPE') != 'TXT':
            return False
        value = matches[0].get('VALUE')
        match = re.search(r'\bp=([A-Za-z0-9+/=]+)', value) if isinstance(value, str) else None
        return bool(match and match.group(1) == self._dkim_public_key(username, domain))

    def _dkim_public_key(self, username, domain):
        path = self.hestia / 'data/users' / username / 'mail' / (domain + '.pub')
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | os.O_CLOEXEC)
            try:
                info = os.fstat(fd)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                        info.st_uid != 0 or not (200 <= info.st_size <= 8192)):
                    raise Refused('DKIM public key needs administrator review.')
                public = os.read(fd, 8193).decode('ascii')
            finally:
                os.close(fd)
        except (OSError, UnicodeError) as exc:
            raise Refused('DKIM public key needs administrator review.') from exc
        key = ''.join(line.strip() for line in public.splitlines()
                      if not line.startswith('-----'))
        if not re.fullmatch(r'[A-Za-z0-9+/=]{200,6000}', key):
            raise Refused('DKIM public key needs administrator review.')
        return key

    def _remove_partial_dkim_record(self, username, domain, selector, matches):
        if len(matches) != 1:
            raise Refused('Target DKIM DNS record needs administrator review.')
        record_id, record = matches[0]
        if not isinstance(record_id, str) or not re.fullmatch(r'[0-9]{1,10}', record_id):
            raise Refused('Target DKIM DNS record needs administrator review.')
        key = self._dkim_public_key(username, domain)
        value = record.get('VALUE') if isinstance(record, dict) else None
        match = re.search(r'\bp=([A-Za-z0-9+/=]+)', value) if isinstance(value, str) else None
        if (not isinstance(record, dict) or record.get('TYPE') != 'TXT' or
                not match or match.group(1) != key):
            raise Refused('Target DKIM DNS record needs administrator review.')
        self.runner('v-delete-dns-record', username, domain, record_id)

    def _change_dkim_selector(self, actor, username, domain, request):
        self._confirm(request, domain)
        target = self._dkim_selector(request.get('selector'))
        with self._customer_change_lock(username):
            self.db.execute('BEGIN IMMEDIATE')
            try:
                owner = self.db.execute('SELECT reseller, identity FROM customers WHERE username=?',
                                        (username,)).fetchone()
                if (not owner or owner['reseller'] != actor or
                        self.account(username, 'user')[0] != owner['identity'] or
                        self.db.execute('SELECT 1 FROM web_ip_changes WHERE customer=?',
                                        (username,)).fetchone() or
                        self.db.execute('SELECT 1 FROM mail_dkim_changes WHERE customer=?',
                                        (username,)).fetchone()):
                    raise Refused('Customer access or DKIM operation changed.')
                item = self._mail_domain(username, domain)
                if item.get('DKIM') != 'yes':
                    raise Refused('Enable DKIM before changing its selector.')
                if item.get('SUSPENDED') == 'yes':
                    raise Refused('Restore the MAIL domain before changing DKIM.')
                source = self._dkim_selector(item.get('DKIM_SELECTOR') or 'mail')
                if target == source:
                    raise Refused('DKIM already uses this selector.')
                local_dns = self._check_dkim_record_available(username, domain, target)
                self.db.execute('INSERT INTO mail_dkim_changes VALUES (?,?,?,?,?,?,?,?,?)',
                                (username, actor, owner['identity'], domain, source, target,
                                 int(local_dns), 'running', int(time.time())))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            row = self.db.execute('SELECT * FROM mail_dkim_changes WHERE customer=?',
                                  (username,)).fetchone()
            self._finish_dkim_change(row)

    def _apply_dkim_change(self, row):
        username = identifier(row['customer'], USER, 'customer')
        domain = self._domain(row['domain'])
        source = self._dkim_selector(row['source'])
        target = self._dkim_selector(row['target'])
        if source == target or row['local_dns'] not in (0, 1):
            raise Refused('Invalid saved DKIM operation.')
        if self.account(username, 'user')[0] != row['identity']:
            raise Refused('Customer identity changed during DKIM operation.')
        item = self._mail_domain(username, domain)
        if item.get('SUSPENDED') == 'yes':
            raise Refused('Restore the MAIL domain before recovering DKIM.')
        local_dns = bool(row['local_dns'])
        if local_dns:
            zones = self._resource(username, 'dns')
            if domain not in zones or not isinstance(zones[domain], dict) or zones[domain].get('SUSPENDED') == 'yes':
                raise Refused('Restore the related DNS zone before recovering DKIM.')
        current = item.get('DKIM_SELECTOR') or 'mail'
        if item.get('DKIM') == 'yes' and current == target:
            if self._dkim_selector_applied(username, domain, target, local_dns):
                return
            if local_dns:
                records = self._json_cli('v-list-dns-records', username, domain)
                if any(isinstance(value, dict) and
                       str(value.get('RECORD', '')).lower() == target + '._domainkey'
                       for value in records.values()):
                    raise Refused('Target DKIM DNS record needs administrator review.')
            # Hestia may have set the MAIL flag before its DNS record appeared.
            self.runner('v-delete-mail-domain-dkim', username, domain)
        elif item.get('DKIM') == 'yes' and current == source:
            if local_dns:
                records = self._json_cli('v-list-dns-records', username, domain)
                if any(isinstance(value, dict) and
                       str(value.get('RECORD', '')).lower() == target + '._domainkey'
                       for value in records.values()):
                    raise Refused('Target DKIM DNS record changed during recovery.')
            self.runner('v-delete-mail-domain-dkim', username, domain)
        elif item.get('DKIM') != 'no' or item.get('DKIM_SELECTOR') not in ('', None):
            raise Refused('MAIL DKIM state changed outside the pending operation.')
        if local_dns:
            records = self._json_cli('v-list-dns-records', username, domain)
            matches = [(record_id, value) for record_id, value in records.items()
                       if isinstance(value, dict) and
                       str(value.get('RECORD', '')).lower() == target + '._domainkey']
            if matches:
                self._remove_partial_dkim_record(username, domain, target, matches)
        self.runner('v-add-mail-domain-dkim', username, domain, '', target)
        if not self._dkim_selector_applied(username, domain, target, local_dns):
            raise Refused('Hestia did not complete the DKIM selector change.')

    def _finish_dkim_change(self, row):
        try:
            self._apply_dkim_change(row)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                current = self.db.execute('SELECT * FROM mail_dkim_changes WHERE customer=?',
                                          (row['customer'],)).fetchone()
                if not current or dict(current) != dict(row):
                    raise Refused('DKIM reservation changed.')
                if self.account(row['customer'], 'user')[0] != row['identity']:
                    raise Refused('Customer identity changed during DKIM change.')
                self.db.execute('DELETE FROM mail_dkim_changes WHERE customer=?',
                                (row['customer'],))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
        except Exception as exc:
            self.db.execute("UPDATE mail_dkim_changes SET status='failed' WHERE customer=?",
                            (row['customer'],))
            raise Refused('DKIM selector change needs recovery from the reseller dashboard.') from exc

    def _pending_dkim_view(self, reseller=None):
        if reseller is None:
            rows = self.db.execute('SELECT * FROM mail_dkim_changes ORDER BY created_at, customer')
        else:
            rows = self.db.execute('SELECT * FROM mail_dkim_changes WHERE reseller=? '
                                   'ORDER BY created_at, customer', (reseller,))
        return [dict(customer=row['customer'], reseller=row['reseller'], domain=row['domain'],
                     source=row['source'], target=row['target'], status=row['status']) for row in rows]

    def _recover_dkim(self, actor, role, request):
        username = identifier(request.get('customer'), USER, 'customer')
        row = self.db.execute('SELECT * FROM mail_dkim_changes WHERE customer=?',
                              (username,)).fetchone()
        if not row:
            raise Refused('Pending DKIM change does not exist.')
        if role != 'admin' and (role != 'reseller' or row['reseller'] != actor):
            raise Refused('Customer does not belong to this reseller.')
        self._confirm(request, row['domain'])
        owner = self.db.execute('SELECT reseller, identity FROM customers WHERE username=?',
                                (username,)).fetchone()
        if (not owner or owner['reseller'] != row['reseller'] or
                owner['identity'] != row['identity'] or
                self.account(username, 'user')[0] != row['identity']):
            raise Refused('Customer identity or reseller changed; administrator review required.')
        with self._customer_change_lock(username):
            self._finish_dkim_change(row)
        return dict(customer=username, domain=row['domain'], resolution='finished')

    def _web_alias(self, value):
        if isinstance(value, str) and value.startswith('*.'):
            return '*.' + self._domain(value[2:])
        return self._domain(value)

    def _web_alias_dns_plan(self, username, domain, alias, web):
        """Plan one exact A/AAAA record without the native helper's zone creation."""
        if not self.services()['dns']:
            raise Refused('Hestia DNS service is unavailable.')
        suffix = '.' + domain
        label = alias[:-len(suffix)] if alias.endswith(suffix) else ''
        if not re.fullmatch(r'(?:\*|[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)', label):
            raise Refused('Add DNS for this alias separately in the DNS tab.')
        zones = self._resource(username, 'dns')
        zone = zones.get(domain)
        if not isinstance(zone, dict):
            raise Refused('Create this customer’s DNS zone before syncing a WEB alias.')
        if zone.get('SUSPENDED') != 'no':
            raise Refused('The DNS zone is suspended or unavailable.')
        available = self._web_ips(username)
        address = web.get('IP')
        public = available.get(address)
        if public is None and address in available.values():
            public = address
        if public is None:
            raise Refused('WEB domain IP is unavailable for DNS synchronization.')
        record_type = 'AAAA' if ipaddress.ip_address(public).version == 6 else 'A'
        records = self._json_cli('v-list-dns-records', username, domain)
        matching = []
        for record in records.values():
            if not isinstance(record, dict):
                raise Refused('DNS records need administrator review.')
            if record.get('RECORD') == label:
                matching.append(record)
        if matching:
            if (len(matching) == 1 and matching[0].get('TYPE') == record_type and
                    matching[0].get('VALUE') == public and
                    matching[0].get('SUSPENDED') == 'no'):
                return None
            raise Refused('An existing DNS record for this alias needs review in the DNS tab.')
        return label, record_type, public

    def _redirect(self, value):
        if not isinstance(value, str) or not (1 <= len(value) <= 2048) or value != value.lower():
            raise Refused('Invalid web redirect.')
        if any(ord(char) <= 32 or ord(char) >= 127 for char in value):
            raise Refused('Invalid web redirect.')
        try:
            parsed = urlsplit(value if '://' in value else 'http://' + value)
            if (parsed.scheme not in ('http', 'https') or parsed.username or parsed.password or
                parsed.query or parsed.fragment or parsed.hostname is None):
                raise Refused('Invalid web redirect.')
            self._domain(parsed.hostname)
            if parsed.port is not None and not (1 <= parsed.port <= 65535):
                raise Refused('Invalid web redirect port.')
        except ValueError as exc:
            raise Refused('Invalid web redirect.') from exc
        if not re.fullmatch(r'(?:https?://)?[a-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~/%-]*)?', value):
            raise Refused('Invalid web redirect.')
        return value

    def _resource(self, username, kind, domain=None):
        commands = {
            'web': 'v-list-web-domains', 'dns': 'v-list-dns-domains',
            'mail': 'v-list-mail-domains', 'db': 'v-list-databases',
            'backup': 'v-list-user-backups',
        }
        if kind not in commands:
            raise Refused('Unknown resource type.')
        data = self._json_cli(commands[kind], username)
        if domain is not None and domain not in data:
            raise Refused('Resource does not belong to this customer.')
        return data

    def _delete_domain_without_native_regex_collision(self, username, kind, domain,
                                                      current=None, restart=None):
        current = self._resource(username, kind) if current is None else current
        if domain not in current or any(not isinstance(name, str) or not DOMAIN.fullmatch(name)
                                        for name in current):
            raise Refused('Hestia domain list needs administrator review.')
        # Hestia 1.10.10 deletes from *domain.conf with sed /DOMAIN='$domain'/.
        # An unescaped dot in one domain can also remove another domain's row.
        pattern = re.compile(domain)
        if any(other != domain and pattern.fullmatch(other) for other in current):
            raise Refused('Hestia would also remove another domain. Delete that domain first.')
        command = {'web': 'v-delete-web-domain', 'dns': 'v-delete-dns-domain',
                   'mail': 'v-delete-mail-domain'}[kind]
        args = (username, domain, restart) if restart is not None and kind != 'mail' else (username, domain)
        self.runner(command, *args)

    def _prepare_native_domain_deletion(self, username):
        enabled = self.services()
        for kind in ('web', 'dns', 'mail'):
            if not enabled[kind]:
                continue
            current = self._resource(username, kind)
            if any(not isinstance(name, str) or not DOMAIN.fullmatch(name) for name in current):
                raise Refused('Hestia domain list needs administrator review.')
            while True:
                patterns = {name: re.compile(name) for name in current}
                unsafe = {domain for domain, pattern in patterns.items()
                          if any(other != domain and pattern.fullmatch(other) for other in current)}
                if not unsafe:
                    break
                # Delete a name that an unsafe native regex would remove, but
                # whose own regex cannot remove another name. More literal
                # names have fewer dots and come first.
                candidates = [name for name in current if name not in unsafe and
                              any(other != name and patterns[other].fullmatch(name)
                                  for other in unsafe)]
                if not candidates:
                    raise Refused('Hestia domain deletion order needs administrator review.')
                domain = min(candidates, key=lambda name: (name.count('.'), name))
                self._delete_domain_without_native_regex_collision(
                    username, kind, domain, current=current, restart='no')
                updated = self._resource(username, kind)
                if set(updated) != set(current) - {domain}:
                    raise Refused('Hestia changed another domain during account deletion.')
                current = updated

    def _database_options(self):
        config = self._json_cli('v-list-sys-config').get('config')
        if not isinstance(config, dict):
            raise Refused('Database configuration is unavailable.')
        enabled = set(str(config.get('DB_SYSTEM', '')).split(',')) & {'mysql', 'pgsql'}
        try:
            hosts = json.loads(self.runner('v-list-database-hosts', 'json'))
        except (TypeError, ValueError) as exc:
            raise Refused('Database hosts are unavailable.') from exc
        if not isinstance(hosts, list):
            raise Refused('Database hosts are unavailable.')
        targets = set()
        for item in hosts:
            if not isinstance(item, dict) or item.get('SUSPENDED') == 'yes':
                continue
            db_type, host = item.get('TYPE'), item.get('HOST')
            if (db_type in enabled and isinstance(host, str) and
                    re.fullmatch(r'[A-Za-z0-9._:-]{1,253}', host)):
                targets.add((db_type, host))
        return [dict(type=db_type, host=host, value=db_type + '|' + host)
                for db_type, host in sorted(targets)]

    def database_sso(self, actor, request):
        """Issue Hestia's short-lived phpMyAdmin token for one owned MySQL database."""
        username = identifier(request.get('customer'), USER, 'customer')
        fields = self.customer(username, actor)
        if fields.get('SUSPENDED') == 'yes':
            raise Refused('Suspended customer cannot use phpMyAdmin sign-in.')
        database = identifier(request.get('database'), DBNAME, 'database')
        item = self._resource(username, 'db', database)[database]
        if not isinstance(item, dict) or item.get('TYPE') != 'mysql' or item.get('SUSPENDED') == 'yes':
            raise Refused('This database is unavailable for phpMyAdmin sign-in.')
        host = item.get('HOST')
        if not isinstance(host, str) or not re.fullmatch(r'[A-Za-z0-9._:-]{1,253}', host):
            raise Refused('Database host is unavailable.')
        ip = request.get('client_ip')
        if not isinstance(ip, str) or len(ip) > 1024 or not ip or any(ord(c) < 33 or ord(c) > 126 for c in ip):
            raise Refused('Browser address is unavailable for phpMyAdmin sign-in.')
        config_path = self.hestia / 'conf/hestia.conf'
        sso_path = PMA_SSO
        if config_path.is_symlink() or not config_path.is_file() or sso_path.is_symlink() or not sso_path.is_file():
            raise Refused('Hestia phpMyAdmin SSO is disabled.')
        config = dict(CONF_LINE.findall(config_path.read_text(encoding='utf-8')))
        key = config.get('PHPMYADMIN_KEY', '')
        if not key or len(key) > 256:
            raise Refused('Hestia phpMyAdmin SSO is disabled.')
        # Fail closed if a later Hestia version changes the native token contract.
        native = sso_path.read_text(encoding='utf-8')
        if 'function sso_expected_token(' not in native or 'hash_hmac(' not in native:
            raise Refused('Hestia phpMyAdmin SSO token format is unsupported.')
        issued = int(time.time())
        payload = '\0'.join((database, username, ip, str(issued), host)).encode('utf-8')
        token = hmac.new(key.encode('utf-8'), payload, hashlib.sha256).hexdigest()
        return dict(customer=username, database=database, host=host, exp=issued,
                    hestia_token=token)

    def _stats_options(self):
        config = self._json_cli('v-list-sys-config').get('config')
        if not isinstance(config, dict):
            raise Refused('Web statistics configuration is unavailable.')
        raw = config.get('STATS_SYSTEM', '')
        if raw == '':
            return []
        if not isinstance(raw, str):
            raise Refused('Web statistics configuration is unavailable.')
        options = raw.split(',')
        if (len(options) > 8 or len(options) != len(set(options)) or
                not all(re.fullmatch(r'[a-z0-9_-]{1,32}', option) for option in options)):
            raise Refused('Web statistics configuration is unavailable.')
        return options

    def _fastcgi_available(self):
        config = self._json_cli('v-list-sys-config').get('config')
        return (isinstance(config, dict) and config.get('WEB_SYSTEM') == 'nginx' and
                self._user_policy_enabled('POLICY_USER_EDIT_WEB_TEMPLATES'))

    def _web_domain(self, username, domain):
        self._resource(username, 'web', domain)
        data = self._json_cli('v-list-web-domain', username, domain)
        if domain not in data or not isinstance(data[domain], dict):
            raise Refused('Web domain details are unavailable.')
        return data[domain]

    def _certificate_details(self, username, domain, kind, reveal=False):
        if kind not in ('web', 'mail'):
            raise Refused('Unknown certificate service.')
        self._resource(username, kind, domain)
        data = self._json_cli('v-list-' + kind + '-domain-ssl', username, domain).get(domain)
        if not isinstance(data, dict):
            raise Refused('Hestia certificate details are unavailable.')
        metadata = {}
        for field in ('SUBJECT', 'ALIASES', 'NOT_BEFORE', 'NOT_AFTER',
                      'SIGNATURE', 'PUB_KEY', 'ISSUER'):
            value = data.get(field, '')
            if not isinstance(value, str) or len(value) > 4096 or any(ord(char) < 32 for char in value):
                raise Refused('Hestia certificate details are invalid.')
            metadata[field] = value
        if not reveal:
            return metadata
        pem = {}
        for field in ('CRT', 'KEY', 'CA'):
            value = data.get(field, '')
            if (not isinstance(value, str) or len(value) > 65536 or
                any(ord(char) < 32 and char not in '\r\n' for char in value)):
                raise Refused('Hestia certificate data is invalid.')
            pem[field] = value
        if not pem['CRT'] or not pem['KEY']:
            raise Refused('Hestia certificate and private key are unavailable.')
        return dict(metadata=metadata, pem=pem)

    def _web_ips(self, username, *, include_owners=False):
        data = self._json_cli('v-list-user-ips', username)
        if len(data) > 128:
            raise Refused('Too many available Hestia IP addresses.')
        available = {}
        owned = set()
        for address, item in data.items():
            if not isinstance(address, str) or not isinstance(item, dict):
                raise Refused('Invalid Hestia IP address response.')
            try:
                ipaddress.ip_address(address)
            except ValueError as exc:
                raise Refused('Invalid Hestia IP address response.') from exc
            if item.get('STATUS') not in ('shared', 'dedicated'):
                continue
            public = item.get('NAT') or address
            try:
                ipaddress.ip_address(public)
            except (TypeError, ValueError) as exc:
                raise Refused('Invalid Hestia NAT address.') from exc
            available[address] = str(public)
            if item.get('STATUS') == 'dedicated' and item.get('OWNER') == username:
                owned.add(address)
        return (available, owned) if include_owners else available

    @contextmanager
    def _customer_change_lock(self, username):
        if os.name != 'posix':
            yield
            return
        path = self.state / ('customer-change-' + username + '.lock')
        fd = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
                raise Refused('Customer change lock is unavailable.')
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused('Customer change is still running.') from exc
            self.customer_change_lock_fd = fd
            yield
        finally:
            self.customer_change_lock_fd = None
            os.close(fd)

    @contextmanager
    def _ownership_map_lock(self, exclusive=False):
        """Keep a multi-customer read stable without locking unrelated writes."""
        if os.name != 'posix':
            yield
            return
        path = self.state / '.ownership-map.lock'
        fd = os.open(path, os.O_RDONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    info.st_nlink != 1 or info.st_size != 0):
                raise Refused('Customer ownership lock is unavailable.')
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused('Customer ownership is busy.') from exc
            yield
        finally:
            os.close(fd)

    @contextmanager
    def _file_manager_request_gate(self):
        """Prevent a FileGator request from outliving ownership or suspension."""
        if os.name != 'posix':
            yield
            return
        path = FILEGATOR_TMP / '.requests.lock'
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except OSError as exc:
            raise Refused('File Manager request lock is unavailable.') from exc
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or
                    info.st_gid != pwd.getpwnam('hestiaweb').pw_gid or
                    info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o640 or
                    os.read(fd, 128) != b'# Managed by reseller-for-hestia\n'):
                raise Refused('File Manager request lock changed.')
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise Refused('File Manager request is still running.') from exc
            yield
        finally:
            os.close(fd)

    def _change_web_ip(self, actor, username, domain, item, target):
        available = self._web_ips(username)
        if not isinstance(target, str) or target not in available:
            raise Refused('IP address is unavailable to this customer.')
        if item.get('IP') in (target, available[target]):
            raise Refused('WEB domain already uses this IP address.')
        if item.get('SUSPENDED') == 'yes':
            raise Refused('Restore the WEB domain before changing its IP address.')
        aliases = item.get('ALIAS', '')
        if not isinstance(aliases, str) or len(aliases) > 8192:
            raise Refused('Invalid WEB domain aliases.')
        names = [domain]
        for alias in aliases.split(',') if aliases else []:
            self._web_alias(alias)
            if alias not in names:
                names.append(alias)
        if len(names) > 128:
            raise Refused('Too many WEB domain aliases.')
        dns = self._resource(username, 'dns') if self.services()['dns'] else {}
        zones = {}
        for name in names:
            if name in dns:
                zone = dns[name]
                if not isinstance(zone, dict) or zone.get('SUSPENDED') == 'yes':
                    raise Refused('Restore related DNS zones before changing the WEB IP address.')
                old_ip = zone.get('IP')
                try:
                    ipaddress.ip_address(old_ip)
                except (TypeError, ValueError) as exc:
                    raise Refused('Related DNS zone IP is unavailable.') from exc
                zones[name] = old_ip
        mail = self._resource(username, 'mail') if self.services()['mail'] else {}
        if domain in mail and (not isinstance(mail[domain], dict) or
                               mail[domain].get('SUSPENDED') == 'yes'):
            raise Refused('Restore the related MAIL domain before changing the WEB IP address.')
        source = item.get('IP')
        try:
            ipaddress.ip_address(source)
        except (TypeError, ValueError) as exc:
            raise Refused('Current WEB IP is unavailable.') from exc
        with self._customer_change_lock(username):
            self.db.execute('BEGIN IMMEDIATE')
            try:
                customer = self.db.execute('SELECT reseller, identity FROM customers WHERE username=?',
                                           (username,)).fetchone()
                if (not customer or customer['reseller'] != actor or
                        self.account(username, 'user')[0] != customer['identity'] or
                        self.db.execute('SELECT 1 FROM web_ip_changes WHERE customer=?',
                                        (username,)).fetchone() or
                        self.db.execute('SELECT 1 FROM mail_dkim_changes WHERE customer=?',
                                        (username,)).fetchone()):
                    raise Refused('Customer access or WEB IP operation changed.')
                self.db.execute('INSERT INTO web_ip_changes VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                                (username, actor, customer['identity'], domain, source, target,
                                 available[target], aliases, json.dumps(zones), int(domain in mail),
                                 'running', int(time.time())))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            row = self.db.execute('SELECT * FROM web_ip_changes WHERE customer=?',
                                  (username,)).fetchone()
            self._finish_web_ip_change(row)

    def _apply_web_ip_change(self, row):
        username, domain = row['customer'], row['domain']
        if self.account(username, 'user')[0] != row['identity']:
            raise Refused('Customer identity changed during WEB IP change.')
        item = self._web_domain(username, domain)
        if item.get('SUSPENDED') == 'yes' or item.get('ALIAS', '') != row['aliases']:
            raise Refused('WEB domain changed during IP operation.')
        available = self._web_ips(username)
        if available.get(row['target']) != row['public']:
            raise Refused('Target IP or NAT mapping changed during WEB IP operation.')
        zones = json.loads(row['zones'])
        if not isinstance(zones, dict) or len(zones) > 128:
            raise Refused('Invalid saved DNS zones for WEB IP operation.')
        dns = self._resource(username, 'dns') if zones else {}
        for name, old_ip in zones.items():
            self._domain(name)
            current = dns.get(name)
            if (not isinstance(current, dict) or current.get('SUSPENDED') == 'yes' or
                    current.get('IP') not in (old_ip, row['public'])):
                raise Refused('Related DNS zone changed during WEB IP operation.')
        if row['mail']:
            mail = self._resource(username, 'mail').get(domain)
            if not isinstance(mail, dict) or mail.get('SUSPENDED') == 'yes':
                raise Refused('Related MAIL domain changed during WEB IP operation.')
        if item.get('IP') not in (row['source'], row['target'], row['public']):
            raise Refused('WEB domain IP changed outside the pending operation.')
        if item.get('IP') not in (row['target'], row['public']):
            self.runner('v-change-web-domain-ip', username, domain, row['target'])
        if self._web_domain(username, domain).get('IP') not in (row['target'], row['public']):
            raise Refused('Hestia did not apply the WEB IP change.')
        for name in zones:
            if dns[name].get('IP') != row['public']:
                self.runner('v-change-dns-domain-ip', username, name, row['public'])
            if self._dns_domain(username, name).get('IP') != row['public']:
                raise Refused('Hestia did not apply a related DNS IP change.')
        if row['mail']:
            self.runner('v-rebuild-mail-domain', username, domain)

    def _finish_web_ip_change(self, row):
        try:
            self._apply_web_ip_change(row)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                current = self.db.execute('SELECT * FROM web_ip_changes WHERE customer=?',
                                          (row['customer'],)).fetchone()
                if not current or dict(current) != dict(row):
                    raise Refused('WEB IP reservation changed.')
                if self.account(row['customer'], 'user')[0] != row['identity']:
                    raise Refused('Customer identity changed during WEB IP change.')
                self.db.execute('DELETE FROM web_ip_changes WHERE customer=?',
                                (row['customer'],))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
        except Exception as exc:
            self.db.execute("UPDATE web_ip_changes SET status='failed' WHERE customer=?",
                            (row['customer'],))
            raise Refused('WEB IP change needs recovery from the reseller dashboard.') from exc

    def _pending_web_ip_view(self, reseller=None):
        if reseller is None:
            rows = self.db.execute('SELECT * FROM web_ip_changes ORDER BY created_at, customer')
        else:
            rows = self.db.execute('SELECT * FROM web_ip_changes WHERE reseller=? '
                                   'ORDER BY created_at, customer', (reseller,))
        return [dict(customer=row['customer'], reseller=row['reseller'], domain=row['domain'],
                     target=row['public'], status=row['status']) for row in rows]

    def _recover_web_ip(self, actor, role, request):
        username = identifier(request.get('customer'), USER, 'customer')
        row = self.db.execute('SELECT * FROM web_ip_changes WHERE customer=?',
                              (username,)).fetchone()
        if not row:
            raise Refused('Pending WEB IP change does not exist.')
        if role != 'admin' and (role != 'reseller' or row['reseller'] != actor):
            raise Refused('Customer does not belong to this reseller.')
        self._confirm(request, row['domain'])
        owner = self.db.execute('SELECT reseller, identity FROM customers WHERE username=?',
                                (username,)).fetchone()
        if (not owner or owner['reseller'] != row['reseller'] or
                owner['identity'] != row['identity'] or
                self.account(username, 'user')[0] != row['identity']):
            raise Refused('Customer identity or reseller changed; administrator review required.')
        with self._customer_change_lock(username):
            self._finish_web_ip_change(row)
        return dict(customer=username, domain=row['domain'], resolution='finished')

    def _dns_domain(self, username, domain):
        self._resource(username, 'dns', domain)
        data = self._json_cli('v-list-dns-domain', username, domain)
        if domain not in data or not isinstance(data[domain], dict):
            raise Refused('DNS domain details are unavailable.')
        return data[domain]

    def _dnssec_available(self):
        config = self._json_cli('v-list-sys-config').get('config')
        return (isinstance(config, dict) and
                config.get('DNS_CLUSTER_SYSTEM') == 'hestia-zone' and
                config.get('SUPPORT_DNSSEC') == 'yes')

    def _dnssec_public_key(self, username, domain):
        data = self._json_cli('v-list-dnssec-public-key', username, domain)
        item = data.get(domain)
        if not isinstance(item, dict):
            raise Refused('DNSSEC public key is unavailable.')
        fields = {}
        for field in ('RECORD', 'DS', 'KEY', 'KEYTAG', 'FLAG', 'ALGORITHM'):
            value = item.get(field)
            if not isinstance(value, str) or len(value) > 4096 or any(ord(char) < 32 for char in value):
                raise Refused('DNSSEC public key is unavailable.')
            fields[field] = value
        if not fields['RECORD'].strip() or not fields['DS'].strip() or not fields['KEY'].strip() or any(
                not fields[field].isdigit() for field in ('KEYTAG', 'FLAG', 'ALGORITHM')):
            raise Refused('DNSSEC public key is unavailable.')
        return fields

    def _user_policy_enabled(self, key):
        config = self._json_cli('v-list-sys-config').get('config')
        return isinstance(config, dict) and config.get(key) == 'yes'

    def _mail_domain(self, username, domain):
        self._resource(username, 'mail', domain)
        data = self._json_cli('v-list-mail-domain', username, domain)
        if domain not in data or not isinstance(data[domain], dict):
            raise Refused('Mail domain details are unavailable.')
        return data[domain]

    def _mail_protection_available(self):
        config = self._json_cli('v-list-sys-config').get('config')
        if not isinstance(config, dict):
            raise Refused('Hestia mail service configuration is unavailable.')
        antispam = bool(config.get('ANTISPAM_SYSTEM'))
        return dict(antispam=antispam, antivirus=bool(config.get('ANTIVIRUS_SYSTEM')),
                    reject=antispam, dkim=True)

    def _mail_relay_parameters(self, request):
        host = self._field(request, 'relay_host', SMTP_HOST, 'SMTP relay host')
        port = self._field(request, 'relay_port', re.compile(r'^[0-9]{1,5}$'),
                           'SMTP relay port')
        if not 1 <= int(port) <= 65535:
            raise Refused('SMTP relay port is out of range.')
        relay_user = request.get('relay_user', '')
        if (not isinstance(relay_user, str) or len(relay_user) > 254
                or (relay_user and not SMTP_USER.fullmatch(relay_user))):
            raise Refused('Invalid SMTP relay username.')
        relay_password = request.get('relay_password', '')
        if (not isinstance(relay_password, str) or any(
                char in relay_password for char in "'\"|")):
            raise Refused('Invalid SMTP relay password.')
        return host, port, relay_user, relay_password

    def _mail_account_entries(self, value, pattern, label):
        if not isinstance(value, str) or len(value) > 4096:
            raise Refused(f'Invalid {label} list.')
        entries = re.split(r'[\s,]+', value.strip()) if value.strip() else []
        if len(entries) > 100 or any(not pattern.fullmatch(entry) for entry in entries):
            raise Refused(f'Invalid {label} list.')
        if len({entry.casefold() for entry in entries}) != len(entries):
            raise Refused(f'Duplicate {label}.')
        return entries

    def _mail_dns_records(self, username, domain, mail):
        ips = self._json_cli('v-list-user-ips', username)
        if len(ips) > 128:
            raise Refused('Too many available Hestia IP addresses.')
        available = []
        for key, value in ips.items():
            if not isinstance(key, str) or not isinstance(value, dict):
                raise Refused('Customer mail IP address is unavailable.')
            try:
                local = ipaddress.ip_address(key)
                public = ipaddress.ip_address(value.get('NAT') or key)
            except (TypeError, ValueError) as exc:
                raise Refused('Customer mail IP address is unavailable.') from exc
            available.append((local, public, value.get('OWNER') == username))
        if not available:
            raise Refused('Customer mail IP address is unavailable.')

        # Hestia inherits a same-name WEB domain's IP for MAIL. Otherwise its
        # get_user_ip selects the first customer-owned IPv4 before shared IPv4.
        web = self._resource(username, 'web') if self.services()['web'] else {}
        web_domain = web.get(domain)
        web_ip = ((web_domain.get('IP') or web_domain.get('IP6'))
                  if isinstance(web_domain, dict) else None)
        if web_ip:
            try:
                selected = ipaddress.ip_address(web_ip)
            except (TypeError, ValueError) as exc:
                raise Refused('Related WEB domain IP address is unavailable.') from exc
            matches = [public for local, public, _ in available
                       if selected in (local, public)]
            if not matches:
                raise Refused('Related WEB domain IP address is unavailable.')
            address = matches[0]
        else:
            address = min(
                available, key=lambda entry: (entry[0].version != 4,
                                              not entry[2], str(entry[0])))[1]
        ip_type = 'A' if address.version == 4 else 'AAAA'
        ip_spf = 'ip4' if address.version == 4 else 'ip6'
        records = [dict(name='mail.' + domain, type=ip_type, value=str(address), ttl=14400),
                   dict(name=domain, type='MX', value='mail.' + domain + '.',
                        priority=10, ttl=14400),
                   dict(name=domain, type='TXT',
                        value=f'v=spf1 a mx {ip_spf}:{address} -all', ttl=14400),
                   dict(name='_dmarc.' + domain, type='TXT',
                        value='v=DMARC1; p=quarantine; pct=100', ttl=14400)]
        config = self._json_cli('v-list-sys-config').get('config')
        if not isinstance(config, dict):
            raise Refused('Hestia mail configuration is unavailable.')
        if config.get('WEBMAIL_SYSTEM') and config.get('WEBMAIL_ALIAS'):
            alias = config['WEBMAIL_ALIAS']
            if not isinstance(alias, str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', alias):
                raise Refused('Hestia webmail alias is invalid.')
            records.insert(1, dict(name=alias + '.' + domain, type=ip_type,
                                   value=str(address), ttl=14400))
        if mail.get('DKIM') == 'yes':
            data = self._json_cli('v-list-mail-domain-dkim-dns', username, domain)
            if len(data) != 1:
                raise Refused('Mail DKIM record is unavailable.')
            name, item = next(iter(data.items()))
            selector = mail.get('DKIM_SELECTOR') or 'mail'
            if (not isinstance(name, str) or not isinstance(item, dict) or
                not isinstance(selector, str) or
                not re.fullmatch(r'[a-z0-9_-]{1,63}', selector) or
                name != selector + '._domainkey'):
                raise Refused('Mail DKIM record is invalid.')
            value = item.get('TXT', '')
            if not isinstance(value, str):
                raise Refused('Mail DKIM record is invalid.')
            value = value.strip("'\"")
            if (len(value) > 4096 or not re.fullmatch(r'v=DKIM1; k=[a-z0-9-]{1,32}; p=[A-Za-z0-9+/=]+', value)):
                raise Refused('Mail DKIM public key is unavailable.')
            records.append(dict(name=name + '.' + domain, type='TXT', value=value, ttl=3600))
        return records

    def _webmail_options(self):
        config = self._json_cli('v-list-sys-config').get('config')
        if not isinstance(config, dict):
            raise Refused('Hestia webmail configuration is unavailable.')
        if not config.get('WEB_SYSTEM') or not config.get('IMAP_SYSTEM') or not config.get('WEBMAIL_ALIAS'):
            return []
        clients = config.get('WEBMAIL_SYSTEM', '')
        if not isinstance(clients, str):
            return []
        return [client for client in clients.split(',')
                if re.fullmatch(r'[a-z0-9_-]{1,32}', client)]

    def _ftp_account(self, username, item, value):
        if (not isinstance(value, str) or not value.startswith(username + '_') or
            len(value) > 32 or not FTP_SUFFIX.fullmatch(value[len(username) + 1:]) or
            value not in item.get('FTP_USER', '').split(':')):
            raise Refused('FTP account does not belong to this domain.')
        return value

    def _proxy_extensions(self, value):
        if not isinstance(value, str) or not (1 <= len(value) <= 2048):
            raise Refused('Invalid proxy extensions.')
        extensions = [part.strip().lower() for part in value.split(',')]
        if (len(extensions) > 128 or
                any(not (1 <= len(part) <= 64) or part.startswith('.') or
                    part.endswith('.') or '..' in part or
                    any(not (char.isalnum() or char in '_.-') for char in part)
                    for part in extensions) or
                len(set(extensions)) != len(extensions)):
            raise Refused('Invalid proxy extensions.')
        return ','.join(extensions)

    def _ftp_path(self, actor, username, domain, value):
        if (not isinstance(value, str) or len(value) > 255 or not value.startswith('/') or
                value == '/' or any(not re.fullmatch(r'[A-Za-z0-9._-]{1,100}', part)
                                    or part in ('.', '..') for part in value[1:].split('/'))):
            raise Refused('Choose an existing folder inside the WEB domain.')
        _, account, home_fd = self._file_context(actor, {'customer': username})
        fd = home_fd
        try:
            for part in ['web', domain, *value[1:].split('/')]:
                next_fd = os.open(part, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            if os.fstat(fd).st_uid != account.pw_uid:
                raise Refused('FTP folder is not owned by this customer.')
        except OSError as exc:
            raise Refused('FTP folder is unavailable or contains a symlink.') from exc
        finally:
            os.close(fd)
        return value

    def _field(self, request, name, pattern, label=None):
        return identifier(request.get(name), pattern, label or name)

    def _public_resource(self, kind, data):
        fields = RESOURCE_FIELDS[kind]
        return {name: {field: value.get(field, '') if isinstance(value.get(field, ''),
                       (str, int, float, bool)) else '' for field in fields}
                for name, value in data.items() if isinstance(name, str) and isinstance(value, dict)}

    def _password(self, request):
        value = request.get('password')
        if not isinstance(value, str) or not (12 <= len(value) <= 256) or any(ord(c) < 32 for c in value):
            raise Refused('Password must contain 12–256 printable characters.')
        return value

    def _backup(self, username, value):
        if (not isinstance(value, str) or not value.startswith(username + '.') or
            not re.fullmatch(r'[A-Za-z0-9._-]{1,255}\.tar', value)):
            raise Refused('Invalid customer backup name.')
        return value, self._resource(username, 'backup', value)[value]

    def _restic_ready(self, username):
        config = self._json_cli('v-list-sys-config').get('config')
        user = self._json_cli('v-list-user', username).get(username)
        if (not isinstance(config, dict) or config.get('BACKUP_INCREMENTAL') != 'yes' or
                not config.get('BACKUP_SYSTEM') or not isinstance(user, dict) or
                user.get('BACKUPS_INCREMENTAL') != 'yes'):
            raise Refused('Incremental backups are not enabled for this customer by Hestia.')

    def _restic_snapshots(self, username):
        self._restic_ready(username)
        key = self.hestia / 'data/users' / username / 'restic.conf'
        if key.is_symlink():
            raise Refused('Incremental backup key needs administrator review.')
        if not key.is_file():
            return []
        raw = self.runner('v-list-user-backups-restic', username, 'json')
        if not isinstance(raw, str) or len(raw) > 2 * 1024 * 1024:
            raise Refused('Incremental backup list is unavailable or too large.')
        try:
            entries = json.loads(raw)
        except ValueError as exc:
            raise Refused('Incremental backup list is invalid.') from exc
        if not isinstance(entries, list) or len(entries) > 500:
            raise Refused('Incremental backup list is invalid.')
        snapshots = []
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise Refused('Incremental backup list is invalid.')
            snapshot = identifier(entry.get('id'), RESTIC_ID, 'snapshot ID')
            short = entry.get('short_id')
            when = entry.get('time')
            host = entry.get('hostname', '')
            if (snapshot in seen or not isinstance(short, str) or
                    not re.fullmatch(r'[a-f0-9]{8,16}', short) or
                    not snapshot.startswith(short) or not isinstance(when, str) or len(when) > 80 or
                    not isinstance(host, str) or len(host) > 255 or any(ord(c) < 32 for c in host)):
                raise Refused('Incremental backup list is invalid.')
            seen.add(snapshot)
            snapshots.append(dict(id=snapshot, short_id=short, time=when, hostname=host))
        return snapshots

    def _backup_queue_lines(self):
        path = self.hestia / 'data/queue/backup.pipe'
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) |
                         getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0))
        except FileNotFoundError:
            return []
        except OSError as exc:
            raise Refused('Hestia backup queue needs administrator review.') from exc
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_size > 1024 * 1024 or
                    info.st_nlink != 1 or (os.name == 'posix' and info.st_uid != 0)):
                raise Refused('Hestia backup queue needs administrator review.')
            contents = os.read(fd, 1024 * 1024 + 1)
            if len(contents) > 1024 * 1024:
                raise Refused('Hestia backup queue needs administrator review.')
            return contents.decode('utf-8').splitlines()
        except (OSError, UnicodeError) as exc:
            raise Refused('Hestia backup queue needs administrator review.') from exc
        finally:
            os.close(fd)

    def _customer_backup_queued(self, username):
        prefix = (self.hestia / 'bin').as_posix() + '/v-'
        for line in self._backup_queue_lines():
            try:
                tokens = shlex.split(line)
            except ValueError as exc:
                raise Refused('Hestia backup queue needs administrator review.') from exc
            if any(token.startswith(prefix) and tokens[index + 1] == username
                   for index, token in enumerate(tokens[:-1])):
                return True
        return False

    def _restic_queue(self, username):
        lines = self._backup_queue_lines()
        base = re.escape(str(self.hestia / 'bin'))
        user = re.escape(username)
        backup = re.compile(rf'^{base}/v-backup-user-restic {user} yes >> ')
        restore = re.compile(
            rf"^{base}/v-restore-(?:user|web-domain|dns-domain|mail-domain|"
            rf"database|cron-job|file)-restic '{user}' '[a-f0-9]{{64}}' ")
        return dict(backup=any(backup.match(line) for line in lines),
                    restore=any(restore.match(line) for line in lines))

    def _restic_snapshot(self, username, value):
        snapshot = identifier(value, RESTIC_ID, 'snapshot ID')
        if snapshot not in {item['id'] for item in self._restic_snapshots(username)}:
            raise Refused('Snapshot does not belong to this customer.')
        return snapshot

    def _restic_components(self, username, snapshot):
        detail = self._json_cli('v-list-user-backup-restic', username, snapshot).get('snapshot')
        if not isinstance(detail, dict):
            raise Refused('Snapshot contents are unavailable.')
        return self._parse_backup_components(detail)

    def _restic_delete(self, username, snapshot):
        # Hestia 1.10.10 leaves a temporary backup.conf after a Restic forget.
        # Keep that native staging inside our owned state so it is removed.
        with tempfile.TemporaryDirectory(prefix='restic-delete-', dir=self.state) as folder:
            self.runner('v-delete-user-backup-restic', username, snapshot,
                        env={**os.environ, 'BACKUP_TEMP': folder})

    def _restic_path(self, username, value):
        root = '/home/' + username
        if value in (None, ''):
            return root
        if (not isinstance(value, str) or len(value) > 4096 or
                (value != root and not value.startswith(root + '/'))):
            raise Refused('Invalid snapshot path.')
        relative = value[len(root) + 1:] if value != root else ''
        parts = relative.split('/') if relative else []
        if any(part in ('', '.', '..') or any(ord(char) < 32 or ord(char) == 127 for char in part)
               for part in parts) or (parts and parts[0] == 'conf'):
            raise Refused('Invalid snapshot path.')
        return value

    def _restic_restorable(self, username, path):
        root = '/home/' + username + '/'
        if not path.startswith(root):
            return False
        parts = path[len(root):].split('/')
        return bool(parts and parts[0] != 'conf' and all(
            part and part not in ('.', '..') and all(
                char.isalnum() or char in '._@+-' for char in part) for part in parts))

    def _restic_nodes(self, username, snapshot, folder):
        raw = self.runner('v-list-user-files-restic', username, snapshot, folder)
        if not isinstance(raw, str) or len(raw) > 8 * 1024 * 1024:
            raise Refused('Snapshot file listing is unavailable or too large.')
        lines = raw.splitlines()
        if not lines or len(lines) > 10002:
            raise Refused('Snapshot file listing is invalid or too large.')
        try:
            header = json.loads(lines[0])
        except ValueError as exc:
            raise Refused('Snapshot file listing is invalid.') from exc
        if (not isinstance(header, dict) or header.get('message_type') != 'snapshot' or
                header.get('id') != snapshot):
            raise Refused('Snapshot file listing is invalid.')
        nodes = []
        found_folder = False
        for line in lines[1:]:
            try:
                item = json.loads(line)
            except ValueError as exc:
                raise Refused('Snapshot file listing is invalid.') from exc
            if not isinstance(item, dict) or item.get('message_type') != 'node':
                raise Refused('Snapshot file listing is invalid.')
            if not isinstance(item.get('path'), str) or not item['path']:
                raise Refused('Snapshot file listing is invalid.')
            if (item['path'] == '/home/' + username + '/conf' or
                    item['path'].startswith('/home/' + username + '/conf/')):
                continue
            path = self._restic_path(username, item['path'])
            kind = item.get('type')
            if kind not in ('file', 'dir', 'symlink'):
                continue
            if path == folder:
                found_folder = kind == 'dir'
                continue
            if path.rsplit('/', 1)[0] != folder:
                continue
            name = path.rsplit('/', 1)[1]
            if len(name) > 255:
                raise Refused('Snapshot file listing is invalid.')
            size = item.get('size', 0)
            if type(size) is not int or size < 0:
                raise Refused('Snapshot file listing is invalid.')
            nodes.append(dict(path=path, name=name, type=kind, size=size,
                              restorable=kind != 'symlink' and self._restic_restorable(username, path)))
        if not found_folder or len(nodes) > 10000 or len({node['path'] for node in nodes}) != len(nodes):
            raise Refused('Snapshot folder is unavailable or contains too many entries.')
        nodes.sort(key=lambda item: (item['type'] != 'dir', item['name'].casefold()))
        return nodes

    def _backup_folder(self):
        config = self._json_cli('v-list-sys-config').get('config', {})
        folder = config.get('BACKUP') if isinstance(config, dict) else None
        if not isinstance(folder, str) or not folder.startswith('/') or '\x00' in folder:
            raise Refused('Invalid Hestia backup location.')
        return folder

    def _backup_cached(self, username, backup, folder=None):
        if (not backup.startswith(username + '.') or
                not re.fullmatch(r'[A-Za-z0-9._-]{1,255}\.tar', backup)):
            return False
        try:
            folder_fd = os.open(folder or self._backup_folder(), os.O_RDONLY | os.O_DIRECTORY |
                                os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return False
        try:
            try:
                info = os.stat(backup, dir_fd=folder_fd, follow_symlinks=False)
            except FileNotFoundError:
                return False
            return stat.S_ISREG(info.st_mode)
        finally:
            os.close(folder_fd)

    def _backup_components(self, username, backup):
        detail = self._json_cli('v-list-user-backup', username, backup).get(backup)
        if not isinstance(detail, dict):
            raise Refused('Backup contents are unavailable.')
        return self._parse_backup_components(detail)

    @staticmethod
    def _backup_selector(name):
        # Hestia 1.10.10 passes selected names to egrep -x -f. Escape dots so
        # a selected domain or directory cannot match a different object.
        # A literal "no" is Hestia's skip sentinel, so express it as an ERE.
        return 'n[o]' if name == 'no' else name.replace('.', r'\.')

    def _parse_backup_components(self, detail):
        fields = {'web': ('WEB', DOMAIN), 'dns': ('DNS', DOMAIN),
                  'mail': ('MAIL', DOMAIN), 'db': ('DB', DBNAME),
                  'udir': ('UDIR', re.compile(r'^[A-Za-z0-9._-]{1,128}$'))}
        components = {}
        for kind, (field, pattern) in fields.items():
            raw = detail.get(field, '')
            if not isinstance(raw, str) or len(raw) > 32768:
                raise Refused('Backup contents are invalid.')
            names = [name for name in raw.split(',') if name]
            if len(names) > 1000 or len(names) != len(set(names)):
                raise Refused('Backup contents are invalid.')
            for name in names:
                identifier(name, pattern, 'backup component')
                if kind == 'udir' and '..' in name:
                    raise Refused('Backup directory name is invalid.')
            components[kind] = names
        cron = detail.get('CRON', '')
        if not isinstance(cron, str) or (cron and not re.fullmatch(r'[0-9]{1,6}', cron)):
            raise Refused('Backup CRON contents are invalid.')
        components['cron'] = ['jobs'] if cron and int(cron) > 0 else []
        return components

    def _quick_catalog(self, username, domain, mode, app=None, options=None):
        payload = dict(mode=mode, customer=username, domain=domain,
                       app=app, options=options)
        result = subprocess.run(
            [str(self.hestia / 'php/bin/php'), str(Path(__file__).with_name('app_catalog.php'))],
            input=json.dumps(payload), text=True, capture_output=True,
            timeout=600 if mode == 'install' else 90, check=False,
        )
        try:
            data = json.loads(result.stdout)
        except ValueError as exc:
            raise Refused('Hestia application catalog is unavailable.') from exc
        if not isinstance(data, dict) or result.returncode or data.get('ok') is not True:
            raise Refused('Hestia application operation failed. Check its action log.')
        return data

    def _quick_fields(self, username, domain, app):
        data = self._quick_catalog(username, domain, 'options', app)
        fields = data.get('fields')
        if not isinstance(fields, dict) or len(fields) > 50:
            raise Refused('Hestia application options are unavailable.')
        return data

    def _quick_root_clean(self, actor, username, domain):
        # Inspect the complete directory. The retired Files API listed only its
        # first page, which could miss a file after entry 200.
        _, _, directory_fd = self._file_context(actor, {'customer': username})
        try:
            for component in ('web', domain, 'public_html'):
                next_fd = os.open(component, os.O_RDONLY | os.O_DIRECTORY |
                                  os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory_fd)
                os.close(directory_fd)
                directory_fd = next_fd
            with os.scandir(directory_fd) as entries:
                for entry in entries:
                    if (entry.name not in ('index.html', 'robots.txt') or
                            not stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode)):
                        raise Refused('Web root contains files or links.')
        except OSError as exc:
            raise Refused('Web root is unavailable.') from exc
        finally:
            os.close(directory_fd)

    def _quick_install(self, actor, username, request):
        if not self.services()['web']:
            raise Refused('Web service is disabled.')
        domain = self._domain(request.get('domain'))
        web = self._web_domain(username, domain)
        if web.get('CUSTOM_DOCROOT'):
            raise Refused('Quick install requires the default WEB document root.')
        app = self._field(request, 'app', re.compile(r'^[A-Za-z][A-Za-z0-9]{0,40}$'))
        catalog = self._quick_fields(username, domain, app)
        if catalog.get('clean') is not True:
            raise Refused('Remove existing web files before installing an application.')
        self._quick_root_clean(actor, username, domain)
        raw = request.get('app_options')
        if not isinstance(raw, str) or len(raw.encode('utf-8')) > 32768:
            raise Refused('Invalid application options.')
        try:
            supplied = json.loads(raw)
        except ValueError as exc:
            raise Refused('Invalid application options.') from exc
        if not isinstance(supplied, dict) or any(key not in catalog['fields'] for key in supplied):
            raise Refused('Unsupported application option.')
        options = {}
        for key, field in catalog['fields'].items():
            if not isinstance(key, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,63}', key) or not isinstance(field, dict):
                raise Refused('Invalid application option schema.')
            kind = field.get('type')
            value = supplied.get(key, field.get('default', ''))
            if kind == 'boolean':
                if value in ('true', 'false'):
                    value = value == 'true'
                if type(value) is not bool:
                    raise Refused('Invalid application switch.')
            elif kind in ('text', 'password', 'select'):
                if not isinstance(value, str) or len(value) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in value):
                    raise Refused('Invalid application field.')
                if kind == 'select':
                    choices = field.get('choices')
                    if not isinstance(choices, list) or value not in [choice.get('value') for choice in choices if isinstance(choice, dict)]:
                        raise Refused('Application selection is unavailable.')
                elif key in ('database_name', 'database_user'):
                    if not re.fullmatch(r'[A-Za-z0-9_]{1,63}', value):
                        raise Refused('Invalid database name or user.')
                elif kind == 'password' and key != 'database_password' and not (12 <= len(value) <= 256):
                    raise Refused('Application password must contain 12–256 characters.')
                elif not value and key != 'database_password':
                    raise Refused('Application field is required.')
            else:
                raise Refused('Unsupported application field type.')
            if value != '':
                options[key] = value
        if 'database_create' in catalog['fields'] and not self.services()['db']:
            raise Refused('Database service is disabled.')
        if options.get('database_create') is True:
            prefix = username + '_'
            for key in ('database_name', 'database_user'):
                value = options.get(key, '')
                if value and not DBNAME.fullmatch(value if value.startswith(prefix) else prefix + value):
                    raise Refused('Database name or user is too long.')
        if options.get('database_create') is False:
            name, dbuser = options.get('database_name', ''), options.get('database_user', '')
            if not name or not dbuser or not options.get('database_password'):
                raise Refused('Existing database credentials are required.')
            prefix = username + '_'
            database = name if name.startswith(prefix) else prefix + name
            database_user = dbuser if dbuser.startswith(prefix) else prefix + dbuser
            if not DBNAME.fullmatch(database) or not DBNAME.fullmatch(database_user):
                raise Refused('Invalid existing database name or user.')
            item = self._resource(username, 'db', database)[database]
            if (item.get('TYPE') != 'mysql' or item.get('HOST') != options.get('database_host')
                    or item.get('DBUSER') != database_user or item.get('SUSPENDED') == 'yes'):
                raise Refused('Existing database does not belong to this customer.')
        self._quick_catalog(username, domain, 'install', app, options)
        return dict(customer=username, kind='quick-app', app=app, domain=domain)

    def _backup_exclusions(self, username):
        data = self._json_cli('v-list-user-backup-exclusions', username)
        result = {}
        for field in ('WEB', 'DNS', 'MAIL', 'DB', 'CRON', 'USER'):
            entries = data.get(field)
            if not isinstance(entries, dict) or len(entries) > 100:
                raise Refused('Backup exclusions are unavailable.')
            values = []
            for name, suffix in entries.items():
                if (not isinstance(name, str) or not isinstance(suffix, str) or
                        len(name) + len(suffix) > 1024):
                    raise Refused('Backup exclusions are invalid.')
                # Hestia's JSON format joins multiple WEB/MAIL suffixes with
                # commas although the stored exclusion uses colons.
                if field in ('WEB', 'MAIL'):
                    suffix = suffix.replace(',', ':')
                values.append(name + (':' + suffix if suffix else ''))
            result[field.lower()] = values
        return result

    def _set_backup_exclusions(self, username, request):
        fields = {}
        for field in ('web', 'dns', 'mail', 'db', 'cron', 'user'):
            raw = request.get('exclude_' + field)
            if not isinstance(raw, str) or len(raw) > 4096:
                raise Refused('Invalid backup exclusions.')
            entries = [] if not raw.strip() else [item.strip() for item in raw.split(',')]
            if len(entries) > 100 or any(not item for item in entries) or len(set(entries)) != len(entries):
                raise Refused('Invalid backup exclusions.')
            seen_domains = set()
            for entry in entries:
                if '..' in entry or "'" in entry or any(ord(char) < 33 or ord(char) > 126
                                                   for char in entry):
                    raise Refused('Invalid backup exclusion entry.')
                if field in ('web', 'mail'):
                    parts = entry.split(':')
                    if len(parts) > 101 or not all(parts):
                        raise Refused('Invalid backup exclusion entry.')
                    domain_key = parts[0].casefold()
                    if domain_key in seen_domains:
                        raise Refused('Combine exclusions for the same domain into one entry.')
                    seen_domains.add(domain_key)
                    if parts[0] != '*':
                        domain = self._domain(parts[0])
                        self._resource(username, field, domain)
                    for segment in parts[1:]:
                        if field == 'mail':
                            identifier(segment, re.compile(r'^[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}$'),
                                       'mail exclusion')
                        elif not re.fullmatch(r'[A-Za-z0-9_.][A-Za-z0-9_.-]*(?:/[A-Za-z0-9_.-]+)*/?', segment):
                            raise Refused('Invalid web backup exclusion path.')
                elif field == 'dns':
                    if entry != '*':
                        self._resource(username, 'dns', self._domain(entry))
                elif field == 'db':
                    if entry != '*':
                        self._resource(username, 'db', identifier(entry, DBNAME, 'database'))
                elif field == 'cron':
                    if entry != '*':
                        raise Refused('CRON exclusions only support *.')
                elif field == 'user':
                    if entry != '*' and not re.fullmatch(
                            r'[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*/?', entry):
                        raise Refused('Invalid user directory exclusion.')
            fields[field.upper()] = ','.join(entries)
        with tempfile.TemporaryDirectory(prefix='hst_reseller_exclusions_') as folder:
            path = Path(folder) / 'exclusions.conf'
            path.write_text(''.join(f"{key}='{value}'\n" for key, value in fields.items()),
                            encoding='ascii')
            path.chmod(0o600)
            self.runner('v-update-user-backup-exclusions', username, str(path))

    def _run_with_password(self, command, *args, password, trailing=()):
        secret = self._secret(password)
        try:
            self.runner(command, *args, secret, *trailing)
        finally:
            Path(secret).unlink(missing_ok=True)

    def _pem(self, value, kind):
        if (not isinstance(value, str) or not (1 <= len(value) <= 65536)
                or not value.isascii()):
            raise Refused('Invalid SSL certificate or key.')
        value = value.replace('\r\n', '\n').strip() + '\n'
        if any(ord(char) < 32 and char != '\n' for char in value):
            raise Refused('Invalid SSL certificate or key.')
        labels = ('CERTIFICATE',) if kind == 'certificate' else (
            'PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY')
        if not any(value.startswith(f'-----BEGIN {label}-----\n') and
                   f'-----END {label}-----' in value for label in labels):
            raise Refused('Invalid SSL certificate or key.')
        return value

    def _install_ssl(self, command, username, domain, request):
        certificate = self._pem(request.get('certificate'), 'certificate')
        private_key = self._pem(request.get('private_key'), 'private_key')
        authority = request.get('ca_certificate', '')
        if authority:
            authority = self._pem(authority, 'certificate')
        with tempfile.TemporaryDirectory(prefix='hst_reseller_ssl_') as folder:
            for suffix, content in (('crt', certificate), ('key', private_key),
                                    ('ca', authority)):
                if content:
                    path = Path(folder) / (domain + '.' + suffix)
                    path.write_text(content, encoding='ascii')
                    path.chmod(0o600)
            self.runner(command, username, domain, folder)

    def _letsencrypt_key_algo(self, request):
        return self._field(request, 'key_algo', re.compile(r'^(ecdsa-256|ecdsa-384|rsa)$'))

    def _generate_ssl(self, command_name, username, domain, names, algorithm):
        if algorithm == 'rsa':
            key_options = ['-newkey', 'rsa:4096']
        else:
            curve = 'prime256v1' if algorithm == 'ecdsa-256' else 'secp384r1'
            key_options = ['-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:' + curve]
        with tempfile.TemporaryDirectory(prefix='hst_reseller_ssl_') as folder:
            certificate = Path(folder) / (domain + '.crt')
            private_key = Path(folder) / (domain + '.key')
            command = ['/usr/bin/openssl', 'req', '-x509', *key_options, '-sha256',
                       '-nodes', '-days', '365', '-keyout', str(private_key),
                       '-out', str(certificate), '-subj', '/CN=' + names[0],
                       '-addext', 'subjectAltName=' + ','.join('DNS:' + name for name in names)]
            try:
                result = subprocess.run(command, capture_output=True, timeout=60, check=False)
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise Refused('Certificate generation failed.') from exc
            if result.returncode or not certificate.is_file() or not private_key.is_file():
                raise Refused('Certificate generation failed.')
            private_key.chmod(0o600)
            self.runner(command_name, username, domain, folder)

    def _generate_web_ssl(self, username, domain, item, request, command_name):
        algorithm = self._letsencrypt_key_algo(request)
        aliases = self._letsencrypt_aliases(item, request)
        names = [domain, *([alias for alias in aliases.split(',') if alias] if aliases else [])]
        self._generate_ssl(command_name, username, domain, names, algorithm)

    def _letsencrypt_aliases(self, item, request):
        configured = item.get('ALIAS', '')
        selected = request.get('le_aliases', [])
        if (not isinstance(configured, str) or not isinstance(selected, list)
                or len(selected) > 64 or not all(isinstance(value, str) for value in selected)
                or len(selected) != len(set(selected))):
            raise Refused('Invalid Let’s Encrypt alias selection.')
        available = set(configured.split(',')) if configured else set()
        for alias in selected:
            if not isinstance(alias, str) or alias not in available or self._web_alias(alias) != alias:
                raise Refused('Let’s Encrypt alias is not attached to this web domain.')
        result = ','.join(selected)
        if len(result) > 2048:
            raise Refused('Too many Let’s Encrypt aliases.')
        return result

    def aggregate_resources(self, actor, request):
        kind = request.get('kind')
        if kind not in ('web', 'dns', 'mail', 'db', 'cron', 'backup'):
            raise Refused('Unknown customer service.')
        if not self.services().get(kind):
            raise Refused('Customer service is unavailable.')
        page = request.get('page', 0)
        # Match the seven-digit page input accepted by the panel. A reseller
        # with many customers must not hit a dead-end after page 1000.
        if type(page) is not int or not 0 <= page <= 9_999_999:
            raise Refused('Invalid customer service page.')
        query = request.get('query', '')
        if not isinstance(query, str) or len(query) > 100 or any(ord(char) < 32 for char in query):
            raise Refused('Invalid customer service search.')
        query = query.strip().casefold()
        page_size = 50
        offset = page * page_size
        rows = []
        unavailable = []
        total = 0
        for owner in self.db.execute('SELECT username FROM customers WHERE reseller=? ORDER BY username',
                                     (actor,)):
            username = owner['username']
            try:
                self.customer(username, actor)
                if kind == 'cron':
                    # The caller holds the shared ownership-map lock. Avoid a
                    # nested customer lock while the transfer path holds its
                    # customer lock before taking the exclusive map lock.
                    items = self._dispatch(dict(actor=actor, action='cron-list', customer=username))['jobs']
                else:
                    items = self._public_resource(kind, self._resource(username, kind))
                # Native account changes can happen outside this addon's locks.
                # Never return a replacement user's resources if that account
                # appeared while the Hestia list command was running.
                self.customer(username, actor)
            except Refused:
                unavailable.append(username)
                continue
            for name, item in sorted(items.items()):
                if query and query not in username.casefold() and query not in name.casefold():
                    continue
                if offset <= total < offset + page_size:
                    rows.append(dict(customer=username, name=name, item=item))
                total += 1
        if kind == 'backup' and rows:
            folder = self._backup_folder()
            for row in rows:
                row['item']['CACHED'] = self._backup_cached(row['customer'], row['name'], folder)
        return dict(kind=kind, rows=rows, page=page, page_size=page_size,
                    total=total, unavailable_customers=unavailable)

    def resources(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        customer_fields = self.customer(username, actor)
        action = request.get('action')
        kind = request.get('kind')
        if not isinstance(kind, str) or not (1 <= len(kind) <= 64):
            raise Refused('Unknown customer service.')
        if action == 'certificate-show':
            if kind not in ('web', 'mail') or not self.services().get(kind):
                raise Refused('Certificate service is unavailable.')
            domain = self._domain(request.get('domain'))
            item = (self._web_domain(username, domain) if kind == 'web'
                    else self._mail_domain(username, domain))
            if item.get('SSL') != 'yes':
                raise Refused('This domain has no installed certificate.')
            certificate = self._certificate_details(username, domain, kind, reveal=True)
            self.customer(username, actor)
            return dict(customer=username, kind=kind, domain=domain,
                        certificate_secret=certificate)
        if action == 'resource-list':
            if kind in CUSTOMER_FEEDS:
                page = request.get('page', 0)
                if type(page) is not int or not 0 <= page <= 1000000:
                    raise Refused('Invalid customer activity page.')
                rows = self._customer_feed(username, kind)
                total = len(rows)
                page_size = 100
                page = min(page, (total - 1) // page_size) if total else 0
                end = total - page * page_size
                start = max(0, end - page_size)
                return dict(customer=username, kind=kind,
                            rows=dict(list(rows.items())[start:end]),
                            page=page, page_size=page_size, total=total)
            if kind == 'backup-exclusions':
                return dict(customer=username, kind=kind,
                            exclusions=self._backup_exclusions(username))
            if kind == 'backup-incremental':
                self._restic_ready(username)
                native_queue = self._restic_queue(username)
                try:
                    snapshots = self._restic_snapshots(username)
                except Refused:
                    if not any(native_queue.values()):
                        raise
                    return dict(customer=username, kind=kind, snapshots=[],
                                native_queue=native_queue, snapshot_error=True)
                return dict(customer=username, kind=kind, snapshots=snapshots,
                            native_queue=native_queue)
            if kind == 'backup-incremental-detail':
                snapshot = self._restic_snapshot(username, request.get('snapshot'))
                return dict(customer=username, kind=kind, snapshot=snapshot,
                            components=self._restic_components(username, snapshot))
            if kind == 'backup-incremental-files':
                snapshot = self._restic_snapshot(username, request.get('snapshot'))
                folder = self._restic_path(username, request.get('folder'))
                page = request.get('page', 0)
                if type(page) is not int or not 0 <= page <= 50:
                    raise Refused('Invalid snapshot page.')
                nodes = self._restic_nodes(username, snapshot, folder)
                start = page * 200
                return dict(customer=username, kind=kind, snapshot=snapshot,
                            folder=folder, page=page, total=len(nodes),
                            nodes=nodes[start:start + 200])
            if kind == 'backup-detail':
                backup, item = self._backup(username, request.get('backup'))
                return dict(customer=username, kind=kind, backup=backup,
                            fetch_required=('google' in item.get('TYPE', '').split(',') and
                                            not self._backup_cached(username, backup)),
                            components=self._backup_components(username, backup))
            if kind in ('quick-apps', 'quick-app'):
                if not self.services()['web']:
                    raise Refused('Web service is disabled.')
                domain = self._domain(request.get('domain'))
                web = self._web_domain(username, domain)
                if web.get('CUSTOM_DOCROOT'):
                    raise Refused('Quick install requires the default WEB document root.')
                if kind == 'quick-apps':
                    catalog = self._quick_catalog(username, domain, 'list')
                    return dict(customer=username, kind=kind, domain=domain,
                                apps=catalog.get('apps', []))
                app = self._field(request, 'app', re.compile(r'^[A-Za-z][A-Za-z0-9]{0,40}$'))
                catalog = self._quick_fields(username, domain, app)
                databases = []
                if 'database_create' in catalog['fields']:
                    databases = [dict(name=name, user=item.get('DBUSER', ''),
                                      host=item.get('HOST', ''))
                                 for name, item in self._resource(username, 'db').items()
                                 if isinstance(item, dict) and item.get('TYPE') == 'mysql'
                                 and item.get('SUSPENDED') != 'yes']
                return dict(customer=username, kind=kind, domain=domain, app=app,
                            fields=catalog['fields'], clean=catalog.get('clean') is True,
                            databases=databases)
            if kind == 'web-domain':
                domain = self._domain(request.get('domain'))
                item = self._web_domain(username, domain)
                certificate_metadata = None
                certificate_error = ''
                if item.get('SSL') == 'yes':
                    try:
                        certificate_metadata = self._certificate_details(username, domain, 'web')
                    except Refused:
                        certificate_error = 'Hestia certificate details are unavailable.'
                templates_editable = self._user_policy_enabled('POLICY_USER_EDIT_WEB_TEMPLATES')
                dns_zone = (self._resource(username, 'dns').get(domain)
                            if self.services()['dns'] else None)
                dns_zone_available = (isinstance(dns_zone, dict) and
                                      dns_zone.get('SUSPENDED') == 'no')
                return dict(customer=username, kind=kind, domain=domain,
                            item=self._public_resource(kind, {domain: item})[domain],
                            certificate_metadata=certificate_metadata,
                            certificate_error=certificate_error,
                            dns_zone_available=dns_zone_available,
                            stats_options=self._stats_options(),
                            fastcgi_available=self._fastcgi_available(),
                            available_ips=[dict(ip=ip, public=public)
                                           for ip, public in sorted(self._web_ips(username).items())],
                            target_domains=sorted(name for name in self._resource(username, 'web')
                                                  if DOMAIN.fullmatch(name)),
                            templates_editable=templates_editable,
                            web_templates=(self._options_cli('v-list-web-templates', r'[A-Za-z0-9_-]{1,64}')
                                           if templates_editable else []),
                            backend_templates=(self._options_cli('v-list-web-templates-backend',
                                                                 r'[A-Za-z0-9_-]{1,64}')
                                               if templates_editable else []),
                            proxy_templates=(self._options_cli('v-list-web-templates-proxy',
                                                               r'[A-Za-z0-9_-]{1,64}')
                                             if templates_editable and self.services()['proxy'] else []))
            if kind == 'web-logs':
                domain = self._domain(request.get('domain'))
                self._resource(username, 'web', domain)
                log_type = self._field(request, 'log_type', re.compile(r'^(access|error)$'))
                command = ('v-list-web-domain-accesslog' if log_type == 'access'
                           else 'v-list-web-domain-errorlog')
                raw = self.runner(command, username, domain, '100', 'plain')
                if not isinstance(raw, str) or len(raw.encode('utf-8')) > 256 * 1024:
                    raise Refused('Web log output is unavailable or too large.')
                return dict(customer=username, kind=kind, domain=domain,
                            log_type=log_type, lines=raw.splitlines()[-100:])
            if kind == 'dns-domain':
                domain = self._domain(request.get('domain'))
                item = self._dns_domain(username, domain)
                templates_editable = self._user_policy_enabled('POLICY_USER_EDIT_DNS_TEMPLATES')
                dnssec_key = None
                dnssec_key_error = ''
                if item.get('DNSSEC') == 'yes':
                    try:
                        dnssec_key = self._dnssec_public_key(username, domain)
                    except Refused:
                        dnssec_key_error = 'Hestia did not return the DNSSEC public key for this zone.'
                return dict(customer=username, kind=kind, domain=domain,
                            item=self._public_resource(kind, {domain: item})[domain],
                            dnssec_key=dnssec_key, dnssec_key_error=dnssec_key_error,
                            dnssec_available=self._dnssec_available(),
                            templates_editable=templates_editable,
                            templates=(self._options_cli('v-list-dns-templates', r'[A-Za-z0-9_-]{1,64}')
                                       if templates_editable else []))
            if kind == 'dns-records':
                domain = self._domain(request.get('domain'))
                self._resource(username, 'dns', domain)
                records = self._json_cli('v-list-dns-records', username, domain)
                return dict(customer=username, kind=kind, records=self._public_resource(kind, records))
            if kind == 'mail-accounts':
                domain = self._domain(request.get('domain'))
                mail_domain = self._resource(username, 'mail', domain)[domain]
                accounts = self._json_cli('v-list-mail-accounts', username, domain)
                selected = request.get('account', '')
                if selected != '':
                    selected = identifier(selected, LOCAL, 'mail account')
                    if selected not in accounts or not isinstance(accounts[selected], dict):
                        raise Refused('Mail account does not belong to this domain.')
                    account_item = accounts[selected]
                    message = ''
                    if (mail_domain.get('SUSPENDED') != 'yes' and
                            account_item.get('AUTOREPLY') == 'yes' and
                            account_item.get('SUSPENDED') != 'yes'):
                        reply = self._json_cli('v-list-mail-account-autoreply',
                                               username, domain, selected)
                        row = reply.get(selected)
                        if not isinstance(row, dict) or not isinstance(row.get('MSG'), str):
                            raise Refused('Mail auto-reply message is unavailable.')
                        message = row['MSG'].replace(r'\n', '\n')
                        if len(message) > 4096:
                            raise Refused('Mail auto-reply message is too long to edit here.')
                    return dict(customer=username, kind=kind, selected_account=selected,
                                accounts=self._public_resource(kind, {selected: account_item}),
                                webmail_client=mail_domain.get('WEBMAIL', ''),
                                autoreply_message=message)
                return dict(customer=username, kind=kind,
                            accounts=self._public_resource(kind, accounts),
                            webmail_client=mail_domain.get('WEBMAIL', ''))
            if kind == 'mail-domain':
                domain = self._domain(request.get('domain'))
                item = self._mail_domain(username, domain)
                certificate_metadata = None
                certificate_error = ''
                if item.get('SSL') == 'yes':
                    try:
                        certificate_metadata = self._certificate_details(username, domain, 'mail')
                    except Refused:
                        certificate_error = 'Hestia certificate details are unavailable.'
                return dict(customer=username, kind=kind, domain=domain,
                            item=self._public_resource(kind, {domain: item})[domain],
                            certificate_metadata=certificate_metadata,
                            certificate_error=certificate_error,
                            protection_available=self._mail_protection_available(),
                            webmail_options=self._webmail_options())
            if kind == 'mail-dns':
                domain = self._domain(request.get('domain'))
                item = self._mail_domain(username, domain)
                return dict(customer=username, kind=kind, domain=domain,
                            records=self._mail_dns_records(username, domain, item))
            if kind == 'dns':
                templates_editable = self._user_policy_enabled('POLICY_USER_EDIT_DNS_TEMPLATES')
                return dict(customer=username, kind=kind,
                            items=self._public_resource(kind, self._resource(username, kind)),
                            dnssec_available=self._dnssec_available(),
                            templates_editable=templates_editable,
                            default_template=customer_fields.get('DNS_TEMPLATE', ''),
                            templates=(self._options_cli('v-list-dns-templates',
                                                         r'[A-Za-z0-9_-]{1,64}')
                                       if templates_editable else []))
            if kind == 'mail':
                return dict(customer=username, kind=kind,
                            items=self._public_resource(kind, self._resource(username, kind)),
                            protection_available=self._mail_protection_available(),
                            webmail_options=self._webmail_options())
            if kind == 'web':
                available = self._web_ips(username)
                services = self.services()
                return dict(customer=username, kind=kind,
                            items=self._public_resource(kind, self._resource(username, kind)),
                            available_ips=[dict(ip=ip, public=public)
                                           for ip, public in sorted(available.items())],
                            dns_available=services['dns'] and self._domain_capacity(customer_fields, 'DNS'),
                            mail_available=services['mail'] and self._domain_capacity(customer_fields, 'MAIL'))
            if kind == 'db':
                return dict(customer=username, kind=kind,
                            items=self._public_resource(kind, self._resource(username, kind)),
                            targets=self._database_options())
            if kind == 'backup':
                items = self._public_resource(kind, self._resource(username, kind))
                folder = self._backup_folder() if items else None
                for name, item in items.items():
                    item['CACHED'] = self._backup_cached(username, name, folder)
                try:
                    self._restic_ready(username)
                    incremental_available = True
                except Refused:
                    incremental_available = False
                return dict(customer=username, kind=kind, items=items,
                            incremental_available=incremental_available)
            return dict(customer=username, kind=kind,
                        items=self._public_resource(kind, self._resource(username, kind)))
        if action != 'resource-change':
            raise Refused('Unknown resource action.')
        operation = request.get('operation')
        domain = None
        if kind == 'quick-app':
            if operation != 'install':
                raise Refused('Unsupported application operation.')
            return self._quick_install(actor, username, request)
        if kind == 'notification':
            notification_id = self._field(request, 'notification_id',
                                          re.compile(r'^[1-9][0-9]{0,8}$'))
            notices = self._customer_feed(username, 'notifications')
            if notification_id not in notices:
                raise Refused('Notification does not belong to this customer.')
            if operation == 'ack':
                self.runner('v-acknowledge-user-notification', username, notification_id)
            elif operation == 'delete':
                self._confirm(request, notification_id)
                self.runner('v-delete-user-notification', username, notification_id)
            else:
                raise Refused('Unsupported notification operation.')
            return dict(customer=username, kind=kind)
        if kind in ('web', 'dns', 'mail', 'dns-records', 'mail-accounts'):
            domain = self._domain(request.get('domain'))
        if kind == 'web':
            if operation == 'add':
                ip = request.get('ip', '')
                if not isinstance(ip, str):
                    raise Refused('Invalid WEB IP address.')
                available, owned = self._web_ips(username, include_owners=True)
                if ip and ip not in available:
                    raise Refused('WEB IP is not assigned to this customer.')
                for flag in ('create_dns', 'create_mail'):
                    if request.get(flag, '') not in ('', 'yes'):
                        raise Refused('Invalid WEB domain option.')
                create_dns = request.get('create_dns') == 'yes'
                create_mail = request.get('create_mail') == 'yes'
                services = self.services()
                if create_dns and not services['dns']:
                    raise Refused('DNS service is unavailable.')
                if create_mail and not services['mail']:
                    raise Refused('MAIL service is unavailable.')
                if create_dns and not self._domain_capacity(customer_fields, 'DNS'):
                    raise Refused('Customer DNS domain limit is reached; clear the DNS option.')
                if create_mail and not self._domain_capacity(customer_fields, 'MAIL'):
                    raise Refused('Customer MAIL domain limit is reached; clear the MAIL option.')
                if create_dns and domain in self._resource(username, 'dns'):
                    raise Refused('DNS zone already exists; clear the DNS option.')
                if create_mail and domain in self._resource(username, 'mail'):
                    raise Refused('MAIL domain already exists; clear the MAIL option.')
                if create_dns and not ip:
                    if not available:
                        raise Refused('Customer has no available WEB IP for DNS creation.')
                    # Hestia's get_user_ip prefers owned IPv4 before shared IPv4.
                    # Select the corresponding private IP explicitly so DNS can
                    # use its public NAT address after WEB creation.
                    ip = min(available, key=lambda address: (
                        ipaddress.ip_address(address).version != 4,
                        address not in owned, address))
                if ip:
                    self.runner('v-add-web-domain', username, domain, ip)
                else:
                    self.runner('v-add-web-domain', username, domain)
                if create_dns:
                    try:
                        actual_ip = self._web_domain(username, domain).get('IP')
                        if actual_ip not in available:
                            raise Refused('New WEB domain IP is unavailable for DNS.')
                        self.runner('v-add-dns-domain', username, domain, available[actual_ip])
                    except (Refused, OSError, subprocess.TimeoutExpired) as exc:
                        raise Refused('WEB domain created, but DNS creation did not finish. Check WEB and DNS before retrying.') from exc
                if create_mail:
                    try:
                        self.runner('v-add-mail-domain', username, domain)
                    except (Refused, OSError, subprocess.TimeoutExpired) as exc:
                        raise Refused('WEB domain created, but MAIL creation did not finish. Check WEB, DNS and MAIL before retrying.') from exc
            elif operation == 'ip-change':
                item = self._web_domain(username, domain)
                self._change_web_ip(actor, username, domain, item, request.get('ip'))
            elif operation in ('delete', 'suspend', 'unsuspend'):
                current = self._resource(username, 'web', domain)
                self._confirm(request, domain) if operation == 'delete' else None
                if operation == 'delete':
                    self._delete_domain_without_native_regex_collision(username, 'web', domain,
                                                                       current=current)
                else:
                    self.runner({'suspend': 'v-suspend-web-domain',
                                 'unsuspend': 'v-unsuspend-web-domain'}[operation], username, domain)
            elif operation in ('docroot-change', 'docroot-reset'):
                self._web_domain(username, domain)
                if operation == 'docroot-reset':
                    self.runner('v-change-web-domain-docroot', username, domain, 'default')
                else:
                    target = self._domain(request.get('target_domain'))
                    self._resource(username, 'web', target)
                    directory = request.get('subdirectory', '')
                    if (not isinstance(directory, str) or len(directory) > 240 or
                            (directory and not re.fullmatch(
                                r'[A-Za-z0-9][A-Za-z0-9._-]{0,62}'
                                r'(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,62}){0,7}', directory))):
                        raise Refused('Invalid document root subdirectory.')
                    if target == domain and not directory:
                        raise Refused('Use reset for the default document root.')
                    self.runner('v-change-web-domain-docroot', username, domain,
                                target, directory, 'yes')
            elif operation in ('proxy-enable', 'proxy-settings', 'proxy-disable', 'cache-purge',
                               'fastcgi-enable', 'fastcgi-settings', 'fastcgi-disable'):
                item = self._web_domain(username, domain)
                if operation.startswith('fastcgi-'):
                    if not self._fastcgi_available():
                        raise Refused('FastCGI cache is unavailable for this Hestia user.')
                    active = item.get('FASTCGI_CACHE') == 'yes'
                    if operation == 'fastcgi-disable':
                        if not active:
                            raise Refused('FastCGI cache is already disabled.')
                        self.runner('v-delete-fastcgi-cache', username, domain, 'yes')
                    else:
                        if active != (operation == 'fastcgi-settings'):
                            raise Refused('FastCGI cache state changed.')
                        duration = request.get('fastcgi_duration')
                        match = (re.fullmatch(r'([1-9][0-9]{0,3})([smd])', duration)
                                 if isinstance(duration, str) else None)
                        if (match is None or
                                int(match[1]) * {'s': 1, 'm': 60, 'd': 86400}[match[2]] > 365 * 86400):
                            raise Refused('Invalid FastCGI cache duration.')
                        self.runner('v-add-fastcgi-cache', username, domain, duration, 'yes')
                elif operation == 'cache-purge':
                    proxy = item.get('PROXY', '')
                    if (item.get('FASTCGI_CACHE') != 'yes' and
                            not (isinstance(proxy, str) and
                                 (proxy == 'caching' or proxy.startswith('caching-')))):
                        raise Refused('Nginx caching is not enabled for this domain.')
                    self.runner('v-purge-nginx-cache', username, domain, 'no')
                elif not self.services()['proxy']:
                    raise Refused('Web proxy service is unavailable.')
                elif not self._user_policy_enabled('POLICY_USER_EDIT_WEB_TEMPLATES'):
                    raise Refused('Hestia server policy does not allow users to edit WEB templates.')
                elif operation == 'proxy-disable':
                    if not item.get('PROXY'):
                        raise Refused('Web proxy is not enabled.')
                    self.runner('v-delete-web-domain-proxy', username, domain)
                else:
                    enabled = bool(item.get('PROXY'))
                    if enabled != (operation == 'proxy-settings'):
                        raise Refused('Web proxy state changed.')
                    template = self._field(request, 'template',
                                           re.compile(r'^[A-Za-z0-9_-]{1,64}$'))
                    if template not in self._options_cli('v-list-web-templates-proxy',
                                                         r'[A-Za-z0-9_-]{1,64}'):
                        raise Refused('Web proxy template is unavailable in Hestia.')
                    extensions = self._proxy_extensions(request.get('proxy_extensions'))
                    if operation == 'proxy-enable':
                        self.runner('v-add-web-domain-proxy', username, domain,
                                    template, extensions)
                    else:
                        if template == item.get('PROXY') and extensions == item.get('PROXY_EXT'):
                            raise Refused('Web proxy settings are already current.')
                        self.runner('v-change-web-domain-proxy-tpl', username, domain,
                                    template, extensions)
            elif operation in ('template-web', 'template-backend', 'template-proxy'):
                item = self._web_domain(username, domain)
                if not self._user_policy_enabled('POLICY_USER_EDIT_WEB_TEMPLATES'):
                    raise Refused('Hestia server policy does not allow users to edit WEB templates.')
                template = self._field(request, 'template', re.compile(r'^[A-Za-z0-9_-]{1,64}$'))
                command = {'template-web': 'v-list-web-templates',
                           'template-backend': 'v-list-web-templates-backend',
                           'template-proxy': 'v-list-web-templates-proxy'}[operation]
                if operation == 'template-proxy' and not self.services()['proxy']:
                    raise Refused('Web proxy service is unavailable.')
                if template not in self._options_cli(command, r'[A-Za-z0-9_-]{1,64}'):
                    raise Refused('Web template is unavailable in Hestia.')
                if operation == 'template-proxy':
                    extensions = item.get('PROXY_EXT', '')
                    if not isinstance(extensions, str) or not re.fullmatch(r'[A-Za-z0-9,]{1,2048}', extensions):
                        raise Refused('Current proxy extensions are unavailable.')
                    self.runner('v-change-web-domain-proxy-tpl', username, domain, template, extensions)
                else:
                    change = ('v-change-web-domain-tpl' if operation == 'template-web'
                              else 'v-change-web-domain-backend-tpl')
                    self.runner(change, username, domain, template)
            elif operation in ('ssl-install', 'ssl-generate', 'ssl-delete', 'letsencrypt-enable',
                               'letsencrypt-disable', 'ssl-force-enable',
                               'ssl-force-disable', 'ssl-hsts-enable', 'ssl-hsts-disable'):
                item = self._web_domain(username, domain)
                if operation == 'ssl-install':
                    if item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Remove the Let’s Encrypt certificate before installing a manual certificate.')
                    command = ('v-change-web-domain-sslcert' if item.get('SSL') == 'yes'
                               else 'v-add-web-domain-ssl')
                    self._install_ssl(command, username, domain, request)
                elif operation == 'ssl-generate':
                    if item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Remove the Let’s Encrypt certificate before generating a manual certificate.')
                    command = ('v-change-web-domain-sslcert' if item.get('SSL') == 'yes'
                               else 'v-add-web-domain-ssl')
                    self._generate_web_ssl(username, domain, item, request, command)
                elif operation == 'ssl-delete':
                    if item.get('SSL') != 'yes' or item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Manual web SSL is not enabled.')
                    if item.get('SSL_FORCE') == 'yes' or item.get('SSL_HSTS') == 'yes':
                        raise Refused('Disable HTTPS redirect and HSTS first.')
                    self._confirm(request, domain)
                    self.runner('v-delete-web-domain-ssl', username, domain)
                elif operation == 'letsencrypt-enable':
                    if item.get('SSL') == 'yes' or item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Remove the current web certificate first.')
                    aliases = self._letsencrypt_aliases(item, request)
                    self.runner('v-add-letsencrypt-domain', username, domain, aliases, '',
                                self._letsencrypt_key_algo(request))
                elif operation == 'letsencrypt-disable':
                    if item.get('LETSENCRYPT') != 'yes':
                        raise Refused('Let’s Encrypt is not enabled for this web domain.')
                    if item.get('SSL_FORCE') == 'yes' or item.get('SSL_HSTS') == 'yes':
                        raise Refused('Disable HTTPS redirect and HSTS first.')
                    self._confirm(request, domain)
                    self.runner('v-delete-letsencrypt-domain', username, domain, '')
                else:
                    if item.get('SSL') != 'yes':
                        raise Refused('Enable web SSL first.')
                    field = 'SSL_FORCE' if operation.startswith('ssl-force-') else 'SSL_HSTS'
                    enable = operation.endswith('enable')
                    if (item.get(field) == 'yes') == enable:
                        raise Refused('Web SSL setting already has this state.')
                    self.runner('v-' + ('add' if enable else 'delete') + '-web-domain-' +
                                ('ssl-force' if field == 'SSL_FORCE' else 'ssl-hsts'),
                                username, domain)
            elif operation in ('alias-add', 'alias-delete', 'alias-dns-add',
                               'redirect-add', 'redirect-delete',
                               'stats-enable', 'stats-change', 'stats-disable', 'stats-auth-set',
                               'stats-auth-disable', 'ftp-add', 'ftp-password',
                               'ftp-delete', 'ftp-path'):
                item = self._web_domain(username, domain)
                if operation.startswith('alias-'):
                    alias = self._web_alias(request.get('alias'))
                    if operation == 'alias-add':
                        sync = request.get('sync_dns', '')
                        if sync not in ('', 'yes'):
                            raise Refused('Invalid alias DNS option.')
                        if alias in item.get('ALIAS', '').split(','):
                            raise Refused('WEB alias already exists.')
                        dns_plan = (self._web_alias_dns_plan(username, domain, alias, item)
                                    if sync == 'yes' else None)
                        self.runner('v-add-web-domain-alias', username, domain, alias, 'yes')
                        if dns_plan is not None:
                            try:
                                self.runner('v-add-dns-record', username, domain,
                                            dns_plan[0], dns_plan[1], dns_plan[2])
                            except (Refused, OSError, subprocess.TimeoutExpired) as exc:
                                raise Refused('WEB alias was added, but DNS was not. Use “Ensure matching DNS” on this alias after checking the DNS tab.') from exc
                    elif operation == 'alias-dns-add':
                        if alias not in item.get('ALIAS', '').split(','):
                            raise Refused('Alias does not belong to this WEB domain.')
                        dns_plan = self._web_alias_dns_plan(username, domain, alias, item)
                        if dns_plan is not None:
                            self.runner('v-add-dns-record', username, domain,
                                        dns_plan[0], dns_plan[1], dns_plan[2])
                    else:
                        if alias not in item.get('ALIAS', '').split(','):
                            raise Refused('Alias does not belong to this domain.')
                        self._confirm(request, alias)
                        self.runner('v-delete-web-domain-alias', username, domain, alias, 'yes')
                elif operation == 'redirect-add':
                    redirect = self._redirect(request.get('redirect'))
                    code = self._field(request, 'http_code', re.compile(r'^(301|302)$'))
                    self.runner('v-add-web-domain-redirect', username, domain, redirect, code, 'yes')
                elif operation == 'redirect-delete':
                    if not item.get('REDIRECT'):
                        raise Refused('Domain has no redirect.')
                    self.runner('v-delete-web-domain-redirect', username, domain, 'yes')
                elif operation == 'stats-enable':
                    if item.get('STATS'):
                        raise Refused('Statistics are already enabled.')
                    options = self._stats_options()
                    stats_system = request.get('stats_system', options[0] if len(options) == 1 else None)
                    if stats_system not in options:
                        raise Refused('Web statistics are unavailable.')
                    self.runner('v-add-web-domain-stats', username, domain, stats_system)
                elif operation == 'stats-change':
                    if not item.get('STATS'):
                        raise Refused('Enable web statistics first.')
                    stats_system = request.get('stats_system')
                    if stats_system not in self._stats_options():
                        raise Refused('Web statistics are unavailable.')
                    if stats_system == item['STATS']:
                        raise Refused('Statistics already use this engine.')
                    self.runner('v-change-web-domain-stats', username, domain, stats_system)
                elif operation == 'stats-disable':
                    if not item.get('STATS'):
                        raise Refused('Statistics are not enabled.')
                    if item.get('STATS_USER'):
                        self.runner('v-delete-web-domain-stats-user', username, domain)
                    self.runner('v-delete-web-domain-stats', username, domain)
                elif operation == 'stats-auth-set':
                    if not item.get('STATS'):
                        raise Refused('Enable web statistics first.')
                    stats_user = self._field(request, 'stats_user',
                                             re.compile(r'^[A-Za-z][A-Za-z0-9._-]{0,31}$'),
                                             'statistics username')
                    self._run_with_password('v-add-web-domain-stats-user', username,
                                            domain, stats_user,
                                            password=self._password(request))
                elif operation == 'stats-auth-disable':
                    if not item.get('STATS_USER'):
                        raise Refused('Statistics authentication is not enabled.')
                    self.runner('v-delete-web-domain-stats-user', username, domain)
                elif operation == 'ftp-add':
                    suffix = self._field(request, 'ftp_suffix', FTP_SUFFIX)
                    account = username + '_' + suffix
                    if len(account) > 32 or account in item.get('FTP_USER', '').split(':'):
                        raise Refused('FTP account name is unavailable.')
                    ftp_path = request.get('ftp_path', '')
                    if not isinstance(ftp_path, str):
                        raise Refused('Invalid FTP folder.')
                    if ftp_path:
                        ftp_path = self._ftp_path(actor, username, domain, ftp_path)
                    password = self._password(request)
                    if ftp_path:
                        self._run_with_password('v-add-web-domain-ftp', username, domain, suffix,
                                                password=password, trailing=(ftp_path,))
                    else:
                        self._run_with_password('v-add-web-domain-ftp', username, domain, suffix,
                                                password=password)
                else:
                    account = self._ftp_account(username, item, request.get('ftp_user'))
                    if operation == 'ftp-password':
                        self._run_with_password('v-change-web-domain-ftp-password', username,
                                                domain, account, password=self._password(request))
                    elif operation == 'ftp-path':
                        path = self._ftp_path(actor, username, domain, request.get('ftp_path'))
                        self.runner('v-change-web-domain-ftp-path', username, domain, account, path)
                    else:
                        self._confirm(request, account)
                        self.runner('v-delete-web-domain-ftp', username, domain, account)
            else:
                raise Refused('Unsupported web operation.')
        elif kind == 'dns':
            if operation == 'add':
                ip = request.get('ip')
                try:
                    ipaddress.ip_address(ip)
                except (ValueError, TypeError) as exc:
                    raise Refused('Invalid IP address.') from exc
                nameservers = []
                gap = False
                for number in range(1, 9):
                    value = request.get(f'ns{number}', '')
                    if not isinstance(value, str):
                        raise Refused('Invalid DNS name server.')
                    if not value:
                        gap = True
                    else:
                        if gap:
                            raise Refused('DNS name servers must be consecutive.')
                        nameservers.append(self._domain(value))
                if nameservers and (len(nameservers) < 2 or len(set(nameservers)) != len(nameservers)):
                    raise Refused('Specify at least two distinct DNS name servers.')
                dnssec = identifier(request.get('dnssec', 'no'),
                                    re.compile(r'^(?:yes|no)$'), 'DNSSEC')
                if dnssec == 'yes' and not self._dnssec_available():
                    raise Refused('DNSSEC is not enabled for this Hestia server.')
                if dnssec == 'yes' and any(ns == domain or ns.endswith('.' + domain)
                                           for ns in nameservers):
                    raise Refused('Create in-zone name-server A records before enabling DNSSEC.')
                template = request.get('template', '')
                if not isinstance(template, str):
                    raise Refused('Invalid DNS template.')
                if template:
                    template = identifier(template, re.compile(r'^[A-Za-z0-9_-]{1,64}$'),
                                          'DNS template')
                    if not self._user_policy_enabled('POLICY_USER_EDIT_DNS_TEMPLATES'):
                        raise Refused('Hestia server policy does not allow users to edit DNS templates.')
                    if template not in self._options_cli('v-list-dns-templates',
                                                         r'[A-Za-z0-9_-]{1,64}'):
                        raise Refused('DNS template is unavailable in Hestia.')
                exp = request.get('exp', '')
                if not isinstance(exp, str):
                    raise Refused('Invalid expiration date.')
                if exp:
                    exp = identifier(exp, re.compile(r'^\d{4}-\d{2}-\d{2}$'), 'expiration date')
                    try:
                        date.fromisoformat(exp)
                    except ValueError as exc:
                        raise Refused('Invalid expiration date.') from exc
                ttl = request.get('ttl', '')
                if not isinstance(ttl, str):
                    raise Refused('Invalid TTL.')
                if ttl:
                    ttl = identifier(ttl, re.compile(r'^[1-9][0-9]{0,7}$'), 'TTL')
                if dnssec == 'yes':
                    self.runner('v-add-dns-domain', username, domain, ip,
                                *nameservers, *([''] * (8 - len(nameservers))), '', 'yes')
                else:
                    self.runner('v-add-dns-domain', username, domain, ip, *nameservers)
                try:
                    if template and template != customer_fields.get('DNS_TEMPLATE', ''):
                        self.runner('v-change-dns-domain-tpl', username, domain, template)
                    if exp:
                        self.runner('v-change-dns-domain-exp', username, domain, exp)
                    if ttl and ttl != '14400':
                        self.runner('v-change-dns-domain-ttl', username, domain, ttl)
                    if dnssec == 'yes':
                        self.runner('v-change-dns-domain-dnssec', username, domain, 'yes')
                except Refused as exc:
                    raise Refused('DNS zone was created, but an advanced setting failed. '
                                  'Review the zone before retrying.') from exc
            elif operation in ('delete', 'suspend', 'unsuspend'):
                current = self._resource(username, 'dns', domain)
                self._confirm(request, domain) if operation == 'delete' else None
                if operation == 'delete':
                    self._delete_domain_without_native_regex_collision(username, 'dns', domain,
                                                                       current=current)
                else:
                    self.runner({'suspend': 'v-suspend-dns-domain',
                                 'unsuspend': 'v-unsuspend-dns-domain'}[operation], username, domain)
            elif operation in ('ip', 'exp', 'ttl', 'soa', 'dnssec', 'template'):
                self._dns_domain(username, domain)
                if operation == 'ip':
                    ip = request.get('ip')
                    try:
                        ipaddress.ip_address(ip)
                    except (ValueError, TypeError) as exc:
                        raise Refused('Invalid IP address.') from exc
                    self.runner('v-change-dns-domain-ip', username, domain, ip)
                elif operation == 'exp':
                    exp = self._field(request, 'exp', re.compile(r'^\d{4}-\d{2}-\d{2}$'))
                    try:
                        date.fromisoformat(exp)
                    except ValueError as exc:
                        raise Refused('Invalid expiration date.') from exc
                    self.runner('v-change-dns-domain-exp', username, domain, exp)
                elif operation == 'ttl':
                    ttl = self._field(request, 'ttl', re.compile(r'^[1-9][0-9]{0,7}$'))
                    self.runner('v-change-dns-domain-ttl', username, domain, ttl)
                elif operation == 'soa':
                    soa = self._domain(request.get('soa'))
                    self.runner('v-change-dns-domain-soa', username, domain, soa)
                elif operation == 'dnssec':
                    if not self._dnssec_available():
                        raise Refused('DNSSEC requires Hestia DNS cluster mode hestia-zone.')
                    status = self._field(request, 'status', re.compile(r'^(?:yes|no)$'))
                    if status == 'no':
                        self._confirm(request, domain)
                    self.runner('v-change-dns-domain-dnssec', username, domain, status)
                else:
                    if not self._user_policy_enabled('POLICY_USER_EDIT_DNS_TEMPLATES'):
                        raise Refused('Hestia server policy does not allow users to edit DNS templates.')
                    template = self._field(request, 'template', re.compile(r'^[A-Za-z0-9_-]{1,64}$'))
                    if template not in self._options_cli('v-list-dns-templates', r'[A-Za-z0-9_-]{1,64}'):
                        raise Refused('DNS template is unavailable in Hestia.')
                    self._confirm(request, domain)
                    self.runner('v-change-dns-domain-tpl', username, domain, template)
            else:
                raise Refused('Unsupported DNS operation.')
        elif kind == 'dns-records':
            self._resource(username, 'dns', domain)
            if operation in ('add', 'change'):
                name = self._field(request, 'record', re.compile(r'^(?:@|\*|[A-Za-z0-9_.-]{1,253})$'))
                record_type = request.get('record_type')
                if record_type not in DNS_RECORD_TYPES:
                    raise Refused('DNS record type is unavailable.')
                value = request.get('value')
                if not isinstance(value, str) or not (1 <= len(value) <= 2048) or any(ord(c) < 32 for c in value):
                    raise Refused('Invalid DNS record value.')
                priority = self._field(request, 'priority', re.compile(r'^[0-9]{1,5}$'))
                if int(priority) > 65535:
                    raise Refused('Invalid DNS record priority.')
                ttl = request.get('ttl', '')
                if not isinstance(ttl, str) or (ttl and not re.fullmatch(r'[1-9][0-9]{0,7}', ttl)):
                    raise Refused('Invalid DNS record TTL.')
                if record_type == 'SRV':
                    parts = value.split()
                    if (len(parts) in (3, 4) and all(part.isascii() and part.isdigit()
                                                     for part in parts[:-1])):
                        value = priority + ' ' + ' '.join(parts[-3:])
                if operation == 'add':
                    args = (username, domain, name, record_type, value, priority)
                    self.runner('v-add-dns-record', *args,
                                *(('', '', ttl) if ttl else ()))
                else:
                    record_id = self._field(request, 'record_id', re.compile(r'^[1-9][0-9]{0,8}$'))
                    if record_id not in self._json_cli('v-list-dns-records', username, domain):
                        raise Refused('DNS record does not belong to this domain.')
                    args = (username, domain, record_id, name, record_type, value, priority)
                    self.runner('v-change-dns-record', *args,
                                *(('', ttl) if ttl else ()))
            elif operation == 'id-change':
                record_id = self._field(request, 'record_id', re.compile(r'^[1-9][0-9]{0,8}$'))
                new_id = self._field(request, 'new_record_id', re.compile(r'^[1-9][0-9]{0,8}$'))
                records = self._json_cli('v-list-dns-records', username, domain)
                if record_id not in records:
                    raise Refused('DNS record does not belong to this domain.')
                if new_id in records:
                    raise Refused('New DNS record ID is already in use.')
                self.runner('v-change-dns-record-id', username, domain, record_id, new_id)
            elif operation in ('delete', 'suspend', 'unsuspend'):
                record_id = self._field(request, 'record_id', re.compile(r'^[1-9][0-9]{0,8}$'))
                records = self._json_cli('v-list-dns-records', username, domain)
                if record_id not in records:
                    raise Refused('DNS record does not belong to this domain.')
                if operation == 'delete':
                    self._confirm(request, record_id)
                    self.runner('v-delete-dns-record', username, domain, record_id)
                else:
                    item = records[record_id]
                    if not isinstance(item, dict) or (item.get('SUSPENDED') == 'yes') != (operation == 'unsuspend'):
                        raise Refused('DNS record suspension state changed.')
                    self.runner('v-' + operation + '-dns-record', username, domain, record_id)
            else:
                raise Refused('Unsupported DNS record operation.')
        elif kind == 'mail':
            if operation == 'add':
                creation_fields = ('antispam', 'antivirus', 'dkim', 'reject',
                                   'selector', 'webmail', 'relay_enabled')
                if not any(field in request for field in creation_fields):
                    self.runner('v-add-mail-domain', username, domain)
                else:
                    available = self._mail_protection_available()
                    selected = {}
                    for feature in ('antispam', 'antivirus', 'dkim', 'reject'):
                        default = 'yes' if available[feature] else 'no'
                        selected[feature] = identifier(request.get(feature, default),
                                                       re.compile(r'^(?:yes|no)$'), feature)
                        if selected[feature] == 'yes' and not available[feature]:
                            raise Refused('Requested mail protection is not enabled on this Hestia server.')
                    if selected['reject'] == 'yes' and selected['antispam'] != 'yes':
                        raise Refused('Spam rejection requires the spam filter.')
                    selector = (self._dkim_selector(request.get('selector', 'mail'))
                                if selected['dkim'] == 'yes' else 'mail')
                    local_dns = (self._check_dkim_record_available(username, domain, selector)
                                 if selected['dkim'] == 'yes' else False)
                    webmail = request.get('webmail')
                    if webmail is not None and (not isinstance(webmail, str) or
                            (webmail and webmail not in self._webmail_options())):
                        raise Refused('Webmail client is not available on this Hestia server.')
                    relay_enabled = identifier(request.get('relay_enabled', 'no'),
                                               re.compile(r'^(?:yes|no)$'), 'SMTP relay selection')
                    relay = self._mail_relay_parameters(request) if relay_enabled == 'yes' else None
                    self.runner('v-add-mail-domain', username, domain,
                                selected['antispam'], selected['antivirus'], selected['dkim'],
                                '2048', '', selected['reject'], selector)
                    try:
                        if selected['dkim'] == 'yes' and not self._dkim_selector_applied(
                                username, domain, selector, local_dns):
                            raise Refused('Hestia did not complete DKIM setup.')
                        if webmail is not None and self._webmail_options():
                            if webmail:
                                self.runner('v-add-mail-domain-webmail', username, domain, webmail)
                            else:
                                self.runner('v-delete-mail-domain-webmail', username, domain)
                        if relay:
                            host, port, relay_user, relay_password = relay
                            secret = self._secret(relay_password, minimum=0)
                            try:
                                self.runner('v-add-mail-domain-smtp-relay', username, domain,
                                            host, relay_user, secret, port)
                            finally:
                                Path(secret).unlink(missing_ok=True)
                    except Refused as exc:
                        raise Refused('MAIL domain was created, but an optional setting failed. '
                                      'Review the domain before retrying.') from exc
            elif operation in ('delete', 'suspend', 'unsuspend'):
                current = self._resource(username, 'mail', domain)
                self._confirm(request, domain) if operation == 'delete' else None
                if operation == 'delete':
                    self._delete_domain_without_native_regex_collision(username, 'mail', domain,
                                                                       current=current)
                else:
                    self.runner({'suspend': 'v-suspend-mail-domain',
                                 'unsuspend': 'v-unsuspend-mail-domain'}[operation], username, domain)
            elif operation in ('antispam-enable', 'antispam-disable',
                               'antivirus-enable', 'antivirus-disable',
                               'dkim-enable', 'dkim-disable',
                               'reject-enable', 'reject-disable'):
                item = self._mail_domain(username, domain)
                feature, mode = operation.split('-', 1)
                field = feature.upper()
                if (item.get(field) == 'yes') == (mode == 'enable'):
                    raise Refused('Mail domain setting already has this state.')
                if mode == 'enable' and not self._mail_protection_available()[feature]:
                    raise Refused('Mail protection service is not enabled on this Hestia server.')
                if feature == 'dkim' and mode == 'disable':
                    self._confirm(request, domain)
                command = 'v-' + ('add' if mode == 'enable' else 'delete') + '-mail-domain-' + feature
                if feature == 'dkim' and mode == 'enable':
                    selector = self._dkim_selector(request.get('selector', 'mail'))
                    local_dns = self._check_dkim_record_available(username, domain, selector)
                    self.runner(command, username, domain, '', selector)
                    if not self._dkim_selector_applied(username, domain, selector, local_dns):
                        raise Refused('Hestia did not complete DKIM setup. Check its mail and DNS state.')
                else:
                    self.runner(command, username, domain)
            elif operation == 'dkim-selector-change':
                self._change_dkim_selector(actor, username, domain, request)
            elif operation in ('catchall-set', 'catchall-disable'):
                item = self._mail_domain(username, domain)
                if operation == 'catchall-set':
                    email = request.get('email')
                    if (not isinstance(email, str) or len(email) > 254 or
                            not re.fullmatch(r'[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}', email)):
                        raise Refused('Invalid catchall address.')
                    command = ('v-add-mail-domain-catchall' if item.get('CATCHALL') in ('', 'no', None)
                               else 'v-change-mail-domain-catchall')
                    self.runner(command, username, domain, email)
                else:
                    if item.get('CATCHALL') in ('', 'no', None):
                        raise Refused('Catchall is not enabled.')
                    self._confirm(request, domain)
                    self.runner('v-delete-mail-domain-catchall', username, domain)
            elif operation in ('ssl-install', 'ssl-generate', 'ssl-delete', 'letsencrypt-enable',
                               'letsencrypt-disable'):
                item = self._mail_domain(username, domain)
                if operation == 'ssl-install':
                    if item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Remove the Let’s Encrypt certificate before installing a manual certificate.')
                    command = ('v-change-mail-domain-sslcert' if item.get('SSL') == 'yes'
                               else 'v-add-mail-domain-ssl')
                    self._install_ssl(command, username, domain, request)
                elif operation == 'ssl-generate':
                    if item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Remove the Let’s Encrypt certificate before generating a manual certificate.')
                    command = ('v-change-mail-domain-sslcert' if item.get('SSL') == 'yes'
                               else 'v-add-mail-domain-ssl')
                    self._generate_ssl(command, username, domain,
                                       ['mail.' + domain], self._letsencrypt_key_algo(request))
                elif operation == 'ssl-delete':
                    if item.get('SSL') != 'yes' or item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Manual mail SSL is not enabled.')
                    self._confirm(request, domain)
                    self.runner('v-delete-mail-domain-ssl', username, domain)
                elif operation == 'letsencrypt-enable':
                    if item.get('SSL') == 'yes' or item.get('LETSENCRYPT') == 'yes':
                        raise Refused('Remove the current mail certificate first.')
                    if not self.services()['web']:
                        raise Refused('Hestia requires a web service for Let’s Encrypt issuance.')
                    self.runner('v-add-letsencrypt-domain', username, domain, '', 'yes',
                                self._letsencrypt_key_algo(request))
                else:
                    if item.get('LETSENCRYPT') != 'yes':
                        raise Refused('Let’s Encrypt is not enabled for this mail domain.')
                    self._confirm(request, domain)
                    self.runner('v-delete-letsencrypt-domain', username, domain, '', 'yes')
            elif operation in ('webmail-enable', 'webmail-disable'):
                item = self._mail_domain(username, domain)
                current = item.get('WEBMAIL', '')
                if operation == 'webmail-enable':
                    client = self._field(request, 'webmail', re.compile(r'^[a-z0-9_-]{1,32}$'))
                    if client not in self._webmail_options():
                        raise Refused('Webmail client is not available on this Hestia server.')
                    if current:
                        raise Refused('Disable existing webmail first.')
                    self.runner('v-add-mail-domain-webmail', username, domain, client)
                else:
                    if not current:
                        raise Refused('Webmail is not enabled.')
                    self._confirm(request, domain)
                    self.runner('v-delete-mail-domain-webmail', username, domain)
            elif operation in ('smtp-relay-set', 'smtp-relay-disable'):
                item = self._mail_domain(username, domain)
                if operation == 'smtp-relay-disable':
                    if item.get('U_SMTP_RELAY') != 'true':
                        raise Refused('SMTP relay is not enabled for this mail domain.')
                    self._confirm(request, domain)
                    self.runner('v-delete-mail-domain-smtp-relay', username, domain)
                else:
                    host, port, relay_user, relay_password = self._mail_relay_parameters(request)
                    secret = self._secret(relay_password, minimum=0)
                    try:
                        self.runner('v-add-mail-domain-smtp-relay', username, domain,
                                    host, relay_user, secret, port)
                    finally:
                        Path(secret).unlink(missing_ok=True)
            else:
                raise Refused('Unsupported mail operation.')
        elif kind == 'mail-accounts':
            self._resource(username, 'mail', domain)
            account = self._field(request, 'account', LOCAL)
            if operation == 'add':
                password = self._password(request)
                quota = request.get('quota', '')
                if not isinstance(quota, str) or not re.fullmatch(r'(?:|unlimited|[0-9]{1,8})', quota):
                    raise Refused('Invalid mailbox quota.')
                quota = quota or 'unlimited'
                aliases = self._mail_account_entries(request.get('aliases', ''), LOCAL, 'alias')
                forwards = self._mail_account_entries(
                    request.get('forwards', ''),
                    re.compile(r'[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}'),
                    'forwarding address')
                if any(not LOCAL.fullmatch(forward.partition('@')[0]) or
                       not DOMAIN.fullmatch(forward.rpartition('@')[2].lower())
                       for forward in forwards):
                    raise Refused('Invalid forwarding address list.')
                discard = identifier(request.get('discard_all', 'no'),
                                     re.compile(r'^(?:yes|no)$'), 'discard selection') == 'yes'
                forward_only = identifier(request.get('forward_only', 'no'),
                                          re.compile(r'^(?:yes|no)$'), 'forward-only selection') == 'yes'
                if account.casefold() in {alias.casefold() for alias in aliases}:
                    raise Refused('A mailbox cannot be its own alias.')
                if discard and (forwards or forward_only):
                    raise Refused('Discard-all cannot be combined with forwarding.')
                if forward_only and not forwards:
                    raise Refused('Forward-only requires a forwarding address.')
                existing = self._json_cli('v-list-mail-accounts', username, domain)
                occupied = set()
                for existing_name, details in existing.items():
                    if not isinstance(existing_name, str) or not isinstance(details, dict):
                        raise Refused('Mail account list is unavailable.')
                    native_aliases = details.get('ALIAS', '')
                    if not isinstance(native_aliases, str):
                        raise Refused('Mail account list is unavailable.')
                    occupied.add(existing_name.casefold())
                    occupied.update(alias.strip().casefold() for alias in native_aliases.split(',')
                                    if alias.strip())
                if account.casefold() in occupied:
                    raise Refused('Mailbox name already exists in this mail domain.')
                if any(alias.casefold() in occupied for alias in aliases):
                    raise Refused('Alias already exists in this mail domain.')
                secret = self._secret(password)
                try:
                    self.runner('v-add-mail-account', username, domain, account, secret, quota)
                finally:
                    Path(secret).unlink(missing_ok=True)
                try:
                    for alias in aliases:
                        self.runner('v-add-mail-account-alias', username, domain, account, alias)
                    if discard:
                        self.runner('v-add-mail-account-forward', username, domain, account,
                                    ':blackhole:')
                        self.runner('v-add-mail-account-fwd-only', username, domain, account)
                    else:
                        for forward in forwards:
                            self.runner('v-add-mail-account-forward', username, domain, account,
                                        forward)
                        if forward_only:
                            self.runner('v-add-mail-account-fwd-only', username, domain, account)
                except Exception as exc:
                    raise Refused('MAIL account was created, but an optional setting failed. '
                                  'Review the account before retrying.') from exc
            elif operation in ('delete', 'password', 'quota', 'suspend', 'unsuspend',
                               'alias-add', 'alias-delete', 'forward-add', 'forward-delete',
                               'forward-only-enable', 'forward-only-disable',
                               'discard-enable', 'discard-disable',
                               'autoreply-set', 'autoreply-disable'):
                accounts = self._json_cli('v-list-mail-accounts', username, domain)
                if account not in accounts:
                    raise Refused('Mail account does not belong to this domain.')
                item = accounts[account]
                if not isinstance(item, dict):
                    raise Refused('Mail account details are unavailable.')
                if operation == 'delete':
                    self._confirm(request, account)
                    self.runner('v-delete-mail-account', username, domain, account)
                elif operation == 'password':
                    self._run_with_password('v-change-mail-account-password', username, domain,
                                            account, password=self._password(request))
                elif operation == 'quota':
                    quota = self._field(request, 'quota', re.compile(r'^(?:unlimited|[0-9]{1,8})$'))
                    self.runner('v-change-mail-account-quota', username, domain, account, quota)
                elif operation in ('suspend', 'unsuspend'):
                    if (item.get('SUSPENDED') == 'yes') != (operation == 'unsuspend'):
                        raise Refused('Mail account suspension state changed.')
                    self.runner('v-' + operation + '-mail-account', username, domain, account)
                elif operation == 'autoreply-set':
                    message = request.get('message')
                    if (not isinstance(message, str) or not (1 <= len(message) <= 4096)
                            or message.startswith('-')
                            or '\\' in message or any(ord(char) < 32 and char != '\n'
                                                     for char in message)):
                        raise Refused('Invalid auto-reply message.')
                    # Hestia writes this argument using echo -e. Only our newline
                    # escapes may reach that interpreter.
                    self.runner('v-add-mail-account-autoreply', username, domain,
                                account, message.replace('\n', r'\n'))
                elif operation == 'autoreply-disable':
                    if item.get('AUTOREPLY') != 'yes':
                        raise Refused('Auto-reply is not enabled.')
                    self._confirm(request, account)
                    self.runner('v-delete-mail-account-autoreply', username, domain, account)
                elif operation in ('forward-only-enable', 'forward-only-disable'):
                    forwards = [address for address in item.get('FWD', '').split(',') if address]
                    if ':blackhole:' in forwards:
                        raise Refused('Use the discard-all control for this mailbox.')
                    if operation == 'forward-only-enable':
                        if not forwards or item.get('FWD_ONLY') == 'yes':
                            raise Refused('A normal forwarding address is required to enable forward-only.')
                        self.runner('v-add-mail-account-fwd-only', username, domain, account)
                    else:
                        if item.get('FWD_ONLY') != 'yes':
                            raise Refused('Forward-only is not enabled.')
                        self.runner('v-delete-mail-account-fwd-only', username, domain, account)
                elif operation in ('discard-enable', 'discard-disable'):
                    forwards = [address for address in item.get('FWD', '').split(',') if address]
                    if operation == 'discard-enable':
                        if forwards not in ([], [':blackhole:']) or item.get('FWD_ONLY') == 'yes':
                            raise Refused('Remove forwarding addresses and disable forward-only first.')
                        self._confirm(request, account)
                        if not forwards:
                            self.runner('v-add-mail-account-forward', username, domain, account,
                                        ':blackhole:')
                        try:
                            self.runner('v-add-mail-account-fwd-only', username, domain, account)
                        except Exception as exc:
                            raise Refused('Discard-all did not complete. Review the mailbox before retrying.') from exc
                    else:
                        if forwards != [':blackhole:']:
                            raise Refused('Discard-all is not enabled.')
                        self._confirm(request, account)
                        try:
                            if item.get('FWD_ONLY') == 'yes':
                                self.runner('v-delete-mail-account-fwd-only', username, domain,
                                            account)
                            self.runner('v-delete-mail-account-forward', username, domain,
                                        account, ':blackhole:')
                        except Exception as exc:
                            raise Refused('Discard-all removal did not finish. '
                                          'Review the mailbox before retrying.') from exc
                elif operation.startswith('alias-'):
                    alias = self._field(request, 'alias', LOCAL)
                    aliases = item.get('ALIAS', '').split(',')
                    if operation == 'alias-add':
                        if alias in aliases:
                            raise Refused('Mail alias already exists.')
                        self.runner('v-add-mail-account-alias', username, domain, account, alias)
                    else:
                        if alias not in aliases:
                            raise Refused('Mail alias does not belong to this account.')
                        self._confirm(request, alias)
                        self.runner('v-delete-mail-account-alias', username, domain, account, alias)
                else:
                    forward = request.get('forward')
                    if (not isinstance(forward, str) or len(forward) > 254 or
                            not re.fullmatch(r'[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}', forward)):
                        raise Refused('Invalid forwarding address.')
                    forwards = item.get('FWD', '').split(',')
                    if ':blackhole:' in forwards:
                        raise Refused('Disable discard-all before editing forwarding addresses.')
                    if operation == 'forward-add':
                        if forward in forwards:
                            raise Refused('Forwarding address already exists.')
                        self.runner('v-add-mail-account-forward', username, domain, account, forward)
                    else:
                        if forward not in forwards:
                            raise Refused('Forwarding address does not belong to this account.')
                        if item.get('FWD_ONLY') == 'yes' and len([entry for entry in forwards if entry]) == 1:
                            raise Refused('Disable forward-only before removing its last address.')
                        self._confirm(request, forward)
                        self.runner('v-delete-mail-account-forward', username, domain, account, forward)
            else:
                raise Refused('Unsupported mail account operation.')
        elif kind == 'db':
            database = self._field(request, 'database', DBNAME)
            if operation == 'add':
                dbuser = self._field(request, 'dbuser', DBNAME)
                targets = {entry['value']: entry for entry in self._database_options()}
                target_value = request.get('db_target')
                target = targets.get(target_value) if isinstance(target_value, str) else None
                if target is None:
                    raise Refused('Database server is unavailable.')
                charset = request.get('charset')
                mysql_charsets = ('big5', 'dec8', 'cp850', 'hp8', 'koi8r', 'latin1',
                                  'latin2', 'swe7', 'ascii', 'ujis', 'sjis', 'hebrew',
                                  'tis620', 'euckr', 'koi8u', 'gb2312', 'greek',
                                  'cp1250', 'gbk', 'latin5', 'armscii8', 'utf8',
                                  'utf8mb4', 'ucs2', 'cp866', 'keybcs2', 'macce',
                                  'macroman', 'cp852', 'latin7', 'cp1251', 'cp1256',
                                  'cp1257', 'binary', 'geostd8', 'cp932', 'eucjpms')
                allowed = mysql_charsets if target['type'] == 'mysql' else ('utf8',)
                if charset not in allowed:
                    raise Refused('Database charset is unavailable.')
                secret = self._secret(self._password(request))
                try:
                    self.runner('v-add-database', username, database, dbuser, secret,
                                target['type'], target['host'], charset)
                finally:
                    Path(secret).unlink(missing_ok=True)
            elif operation in ('delete', 'suspend', 'unsuspend', 'password', 'change-user'):
                item = self._resource(username, 'db', database)[database]
                if operation == 'delete':
                    self._confirm(request, database)
                    self._database_export_reconcile()
                    if self.db.execute("SELECT 1 FROM database_export_jobs WHERE customer=? AND database_name=? "
                                       "AND status IN ('queued','running') LIMIT 1",
                                       (username, database)).fetchone():
                        raise Refused('Wait for the database export before deleting this database.')
                    self.runner('v-delete-database', username, database)
                elif operation in ('suspend', 'unsuspend'):
                    if (item.get('SUSPENDED') == 'yes') != (operation == 'unsuspend'):
                        raise Refused('Database suspension state changed.')
                    self.runner('v-' + operation + '-database', username, database)
                elif operation == 'password':
                    self._run_with_password('v-change-database-password', username, database,
                                            password=self._password(request))
                else:
                    dbuser = self._field(request, 'dbuser', DBNAME)
                    if len(username + '_' + dbuser) > 32:
                        raise Refused('Database username exceeds 32 characters.')
                    password = request.get('password', '')
                    if password == '':
                        self.runner('v-change-database-user', username, database, dbuser)
                    else:
                        self._run_with_password('v-change-database-user', username, database, dbuser,
                                                password=self._password(request))
            else:
                raise Refused('Unsupported database operation.')
        elif kind == 'backup-incremental':
            if operation == 'create':
                self._restic_ready(username)
                self.runner('v-schedule-user-backup-restic', username)
            elif operation in ('delete', 'restore', 'restore-item', 'restore-file'):
                snapshot = self._restic_snapshot(username, request.get('snapshot'))
                if operation == 'delete':
                    self._confirm(request, snapshot)
                    self._restic_delete(username, snapshot)
                elif operation == 'restore':
                    self._confirm(request, snapshot)
                    self.runner('v-schedule-user-restore-restic', username, snapshot)
                elif operation == 'restore-item':
                    component = self._field(request, 'component',
                                            re.compile(r'^(?:web|dns|mail|db|cron)$'))
                    object_name = request.get('object')
                    if object_name not in self._restic_components(username, snapshot)[component]:
                        raise Refused('Component is not in this customer snapshot.')
                    self._confirm(request, component + ':' + object_name)
                    self.runner('v-schedule-user-restore-restic', username, snapshot,
                                component, '' if component == 'cron' else object_name)
                else:
                    path = self._restic_path(username, request.get('path'))
                    if not self._restic_restorable(username, path):
                        raise Refused('Snapshot path cannot be restored by Hestia.')
                    folder = path.rsplit('/', 1)[0]
                    if path not in {item['path'] for item in self._restic_nodes(username, snapshot, folder)
                                    if item['restorable']}:
                        raise Refused('File does not belong to this customer snapshot.')
                    self._confirm(request, path)
                    self.runner('v-schedule-user-restore-restic', username, snapshot, 'file', path)
            else:
                raise Refused('Unsupported incremental backup operation.')
        elif kind == 'backup':
            if operation == 'create':
                self.runner('v-schedule-user-backup', username)
            elif operation == 'exclusions':
                self._set_backup_exclusions(username, request)
            elif operation in ('restore', 'restore-item', 'restore-selected', 'delete', 'fetch'):
                backup, item = self._backup(username, request.get('backup'))
                if operation == 'fetch':
                    if 'google' in item.get('TYPE', '').split(','):
                        raise Refused('Hestia 1.10.10 cannot fetch legacy Google backups.')
                    if not any(value in item.get('TYPE', '').split(',')
                               for value in ('sftp', 'ftp', 'b2', 'rclone')):
                        raise Refused('This backup has no supported remote copy.')
                    self.runner('v-schedule-user-backup-download', username, backup)
                elif operation in ('restore', 'restore-item', 'restore-selected'):
                    if ('google' in item.get('TYPE', '').split(',') and
                            not self._backup_cached(username, backup)):
                        raise Refused('Fetch this backup before restoring it.')
                    if operation == 'restore':
                        self._confirm(request, backup)
                        self.runner('v-schedule-user-restore', username, backup)
                    elif operation == 'restore-item':
                        component = self._field(request, 'component',
                                                re.compile(r'^(?:web|dns|mail|db|cron|udir)$'))
                        object_name = request.get('object')
                        if object_name not in self._backup_components(username, backup)[component]:
                            raise Refused('Component is not in this customer backup.')
                        self._confirm(request, component + ':' + object_name)
                        selected = ['no'] * 6
                        selected[{'web': 0, 'dns': 1, 'mail': 2, 'db': 3,
                                  'cron': 4, 'udir': 5}[component]] = (
                                      'yes' if component == 'cron' else
                                      self._backup_selector(object_name))
                        self.runner('v-schedule-user-restore', username, backup, *selected)
                    else:
                        choices = request.get('selected')
                        if (not isinstance(choices, list) or not 1 <= len(choices) <= 100 or
                                any(not isinstance(choice, str) or len(choice) > 260
                                    for choice in choices) or len(set(choices)) != len(choices)):
                            raise Refused('Select between 1 and 100 distinct backup components.')
                        available = self._backup_components(username, backup)
                        grouped = {kind: [] for kind in ('web', 'dns', 'mail', 'db', 'cron', 'udir')}
                        for choice in choices:
                            component, separator, object_name = choice.partition(':')
                            if not separator or component not in grouped or object_name not in available[component]:
                                raise Refused('Selected component is not in this customer backup.')
                            grouped[component].append(object_name)
                        self._confirm(request, backup)
                        selected = [(','.join(self._backup_selector(name) for name in grouped[kind])
                                     if grouped[kind] else 'no')
                                    for kind in ('web', 'dns', 'mail', 'db')]
                        selected += ['yes' if grouped['cron'] else 'no',
                                     ','.join(self._backup_selector(name) for name in grouped['udir'])
                                     if grouped['udir'] else 'no']
                        self.runner('v-schedule-user-restore', username, backup, *selected)
                else:
                    if 'google' in item.get('TYPE', '').split(','):
                        raise Refused('Hestia 1.10.10 cannot delete legacy Google archives.')
                    self._confirm(request, backup)
                    self.runner('v-delete-user-backup', username, backup)
            else:
                raise Refused('Unsupported backup operation.')
        else:
            raise Refused('Unsupported resource operation.')
        return dict(customer=username, kind=kind)

    def _file_context(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        account = pwd.getpwnam(username)
        ownership = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                    (username, actor)).fetchone()
        if ownership is None:
            raise Refused('Customer access changed.')
        expected = ownership['identity'].split(':')
        home_fd = os.open(account.pw_dir, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
        home_info = os.fstat(home_fd)
        if [str(account.pw_uid), str(home_info.st_dev), str(home_info.st_ino)] != expected[:3]:
            os.close(home_fd)
            raise Refused('Customer account home changed.')
        return username, account, home_fd

    def stream_download(self, request, mode):
        """Keep ownership unchanged until a customer download finishes."""
        downloads = {'--backup-download': self.backup_download,
                     '--database-download': self.database_download,
                     '--web-log-download': self.web_log_download,
                     '--site-download': self.site_download}
        if mode not in downloads or not isinstance(request, dict):
            raise Refused('Invalid download request.')
        actor = identifier(request.get('actor'), USER, 'actor')
        role, _ = self.actor(actor)
        if role != 'reseller':
            raise Refused('Reseller access required.')
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        with self._customer_change_lock(username):
            return downloads[mode](request)

    def backup_download(self, request):
        if not isinstance(request, dict) or request.get('action') != 'backup-download':
            raise Refused('Invalid backup download request.')
        actor = identifier(request.get('actor'), USER, 'actor')
        role, _ = self.actor(actor)
        if role != 'reseller':
            raise Refused('Reseller access required.')
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        backup, _ = self._backup(username, request.get('backup'))
        folder = self._backup_folder()
        folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            try:
                file_fd = os.open(backup, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                  dir_fd=folder_fd)
            except FileNotFoundError as exc:
                raise Refused('Fetch this backup before downloading it.') from exc
            try:
                info = os.fstat(file_fd)
                if not stat.S_ISREG(info.st_mode):
                    raise Refused('Backup is not a regular file.')
                offset, length = download_range(request.get('range'), info.st_size)
                sys.stdout.buffer.write(json.dumps(dict(ok=True, size=length, offset=offset,
                                                        total_size=info.st_size)).encode('utf-8') + b'\n')
                sys.stdout.buffer.flush()
                os.lseek(file_fd, offset, os.SEEK_SET)
                remaining = length
                while remaining:
                    block = os.read(file_fd, min(1024 * 1024, remaining))
                    if not block:
                        raise Refused('Backup changed during download.')
                    sys.stdout.buffer.write(block)
                    remaining -= len(block)
                sys.stdout.buffer.flush()
            finally:
                os.close(file_fd)
        finally:
            os.close(folder_fd)
        return 0

    def site_download(self, request):
        if not isinstance(request, dict) or request.get('action') != 'site-download':
            raise Refused('Invalid site download request.')
        actor = identifier(request.get('actor'), USER, 'actor')
        role, _ = self.actor(actor)
        if role != 'reseller':
            raise Refused('Reseller access required.')
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        domain = self._domain(request.get('domain'))
        self._web_domain(username, domain)
        if request.get('range') is not None:
            raise Refused('Site downloads do not support byte ranges.')
        output = self.runner('v-dump-site', username, domain, 'full').splitlines()
        if len(output) != 2:
            raise Refused('Hestia site archive metadata is invalid.')
        filename, native_path = output
        if not re.fullmatch(re.escape(username + '_' + domain + '_') +
                            r'[0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{2}-[0-9]{2}-[0-9]{2}\.zip',
                            filename):
            raise Refused('Hestia site archive name is invalid.')
        folder = self._backup_folder()
        if native_path != str(Path(folder) / filename):
            raise Refused('Hestia site archive location is invalid.')
        self.customer(username, actor)
        self._web_domain(username, domain)
        folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            file_fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=folder_fd)
            archive_info = None
            try:
                info = os.fstat(file_fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
                    raise Refused('Hestia site archive is unavailable.')
                archive_info = info
                offset, length = 0, info.st_size
                sys.stdout.buffer.write(json.dumps(dict(ok=True, size=length, offset=offset,
                                                        total_size=info.st_size,
                                                        filename=filename)).encode('utf-8') + b'\n')
                sys.stdout.buffer.flush()
                os.lseek(file_fd, offset, os.SEEK_SET)
                remaining = length
                while remaining:
                    block = os.read(file_fd, min(1024 * 1024, remaining))
                    if not block:
                        raise Refused('Hestia site archive changed during download.')
                    sys.stdout.buffer.write(block)
                    remaining -= len(block)
                sys.stdout.buffer.flush()
            finally:
                os.close(file_fd)
                if archive_info is not None:
                    try:
                        current = os.stat(filename, dir_fd=folder_fd, follow_symlinks=False)
                        if (current.st_dev, current.st_ino) == (archive_info.st_dev, archive_info.st_ino):
                            os.unlink(filename, dir_fd=folder_fd)
                    except OSError:
                        pass  # Hestia also schedules native archive cleanup.
        finally:
            os.close(folder_fd)
        return 0

    def web_log_download(self, request):
        if not isinstance(request, dict) or request.get('action') != 'web-log-download':
            raise Refused('Invalid web log download request.')
        actor = identifier(request.get('actor'), USER, 'actor')
        role, _ = self.actor(actor)
        if role != 'reseller':
            raise Refused('Reseller access required.')
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        domain = self._domain(request.get('domain'))
        self._web_domain(username, domain)
        log_type = self._field(request, 'log_type', re.compile(r'^(access|error)$'))
        config_path = self.hestia / 'conf/hestia.conf'
        if config_path.is_symlink() or not config_path.is_file():
            raise Refused('Hestia web configuration is unavailable.')
        config = dict(CONF_LINE.findall(config_path.read_text(encoding='utf-8')))
        web_system = config.get('WEB_SYSTEM')
        if web_system not in ('nginx', 'apache2'):
            raise Refused('Hestia web log location is unavailable.')
        filename = domain + ('.error.log' if log_type == 'error' else '.log')
        opened = []
        try:
            root_fd = os.open(self.log_root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
            opened.append(root_fd)
            for directory in (web_system, 'domains'):
                parent = opened[-1]
                child = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                                dir_fd=parent)
                opened.append(child)
                info = os.fstat(child)
                if info.st_uid != 0 or info.st_mode & 0o022:
                    raise Refused('Web log directory needs administrator review.')
            file_fd = os.open(filename, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC,
                              dir_fd=opened[-1])
            opened.append(file_fd)
            info = os.fstat(file_fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
                raise Refused('Web log file needs administrator review.')
            self.customer(username, actor)
            self._web_domain(username, domain)
            offset, length = download_range(request.get('range'), info.st_size)
            output_name = domain + '.' + log_type + '.log'
            sys.stdout.buffer.write(json.dumps(dict(ok=True, size=length, offset=offset,
                                                    total_size=info.st_size,
                                                    filename=output_name)).encode('utf-8') + b'\n')
            sys.stdout.buffer.flush()
            os.lseek(file_fd, offset, os.SEEK_SET)
            remaining = length
            while remaining:
                block = os.read(file_fd, min(1024 * 1024, remaining))
                if not block:
                    raise Refused('Web log changed during download.')
                sys.stdout.buffer.write(block)
                remaining -= len(block)
            sys.stdout.buffer.flush()
        finally:
            for fd in reversed(opened):
                os.close(fd)
        return 0

    def _database_export_dir(self):
        path = self.state / 'database-exports'
        if path.is_symlink():
            raise Refused('Database export storage is unavailable.')
        path.mkdir(mode=0o700, exist_ok=True)
        info = path.stat()
        if not stat.S_ISDIR(info.st_mode) or (os.name == 'posix' and info.st_uid != 0):
            raise Refused('Database export storage is unavailable.')
        os.chmod(path, 0o700)
        return path

    def _database_export_path(self, job_id, suffix):
        identifier(job_id, ARCHIVE_ID, 'database export job')
        return self._database_export_dir() / (job_id + suffix)

    def _database_backup_location(self, folder=None):
        path = Path(folder if folder is not None else self._backup_folder())
        if not path.is_absolute() or path.is_symlink():
            raise Refused('Database backup location is unavailable.')
        if os.name != 'posix':
            if not path.is_dir():
                raise Refused('Database backup location is unavailable.')
            return path
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or (os.name == 'posix' and info.st_uid != 0):
                raise Refused('Database backup location is unavailable.')
        finally:
            os.close(fd)
        return path

    def _require_database_mount_namespace(self):
        if os.name != 'posix':
            return
        if not Path('/usr/bin/unshare').is_file() or not Path('/usr/bin/mount').is_file():
            raise Refused('SQL export requires private mount namespace support.')
        try:
            result = subprocess.run(['/usr/bin/unshare', '--mount', '--propagation',
                                     'private', '/bin/true'], stdin=subprocess.DEVNULL,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                    timeout=5, check=False)
        except (OSError, subprocess.SubprocessError) as exc:
            raise Refused('SQL export requires private mount namespace support.') from exc
        if result.returncode:
            raise Refused('SQL export requires private mount namespace support.')

    def _database_native_stage(self, row, create=False):
        folder = row['backup_folder']
        if not folder:
            return None
        backup = self._database_backup_location(folder)
        job_id = identifier(row['id'], ARCHIVE_ID, 'database export job')
        path = backup / ('.reseller-for-hestia-db-' + job_id)
        if create:
            path.mkdir(mode=0o700)
        try:
            info = path.lstat()
        except FileNotFoundError:
            return None
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                stat.S_IMODE(info.st_mode) != 0o700 or os.path.ismount(path)):
            raise Refused('Native database staging needs administrator review.')
        return path

    def _database_native_cleanup(self, row):
        path = self._database_native_stage(row)
        if path is not None:
            shutil.rmtree(path)

    def _database_export_lock_busy(self, job_id):
        path = self._database_export_path(job_id, '.lock')
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        except FileNotFoundError:
            return False
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (os.name == 'posix' and info.st_uid != 0):
                raise Refused('Database export lock needs administrator review.')
            if os.name == 'posix':
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return True
            return False
        finally:
            os.close(fd)

    def _database_export_cleanup(self, job_id, include_lock=True):
        row = self.db.execute('SELECT id,backup_folder FROM database_export_jobs WHERE id=?',
                              (job_id,)).fetchone()
        if row is not None:
            self._database_native_cleanup(row)
        for suffix in ('.part', '.sql.gz', '.lock') if include_lock else ('.part', '.sql.gz'):
            path = self._database_export_path(job_id, suffix)
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or (os.name == 'posix' and info.st_uid != 0):
                raise Refused('Database export staging needs administrator review.')
            path.unlink()

    def _database_export_reconcile(self):
        now = int(time.time())
        for row in self.db.execute("SELECT * FROM database_export_jobs WHERE status IN ('queued','running')").fetchall():
            if row['status'] == 'queued' and now - row['created_at'] <= 30:
                continue
            if row['status'] == 'running' and self._database_export_lock_busy(row['id']):
                continue
            message = 'Database export worker stopped.'
            try:
                self._database_export_cleanup(row['id'])
            except (Refused, OSError):
                message += ' Staging needs administrator review.'
            self.db.execute("UPDATE database_export_jobs SET status='failed', message=?, updated_at=? WHERE id=? AND status=?",
                            (message, now, row['id'], row['status']))
        for row in self.db.execute("SELECT id,status FROM database_export_jobs WHERE status IN ('done','failed') AND updated_at<?",
                                   (now - 3600,)).fetchall():
            try:
                self._database_export_cleanup(row['id'])
            except (Refused, OSError):
                continue
            self.db.execute('DELETE FROM database_export_jobs WHERE id=?', (row['id'],))

    def _database_export_busy(self, customer):
        return self.db.execute("SELECT 1 FROM database_export_jobs WHERE customer=? AND status IN ('queued','running') LIMIT 1",
                               (customer,)).fetchone() is not None

    def database_export_start(self, actor, request):
        customer = identifier(request.get('customer'), USER, 'customer')
        self.customer(customer, actor)
        database = identifier(request.get('database'), DBNAME, 'database')
        item = self._resource(customer, 'db', database)[database]
        db_type = item.get('TYPE') if isinstance(item, dict) else None
        if db_type not in ('mysql', 'pgsql'):
            raise Refused('Database is unavailable for export.')
        self._require_database_mount_namespace()
        backup_folder = str(self._database_backup_location())
        identity = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                   (customer, actor)).fetchone()['identity']
        job_id = secrets.token_hex(16)
        now = int(time.time())
        self.db.execute('BEGIN IMMEDIATE')
        try:
            self._database_export_reconcile()
            self.customer(customer, actor)
            if self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                               (customer, actor)).fetchone()['identity'] != identity:
                raise Refused('Customer access changed before database export.')
            if self._database_export_busy(customer):
                raise Refused('This customer already has a database export in progress.')
            active = self.db.execute("SELECT COUNT(*) FROM database_export_jobs WHERE status IN ('queued','running')").fetchone()[0]
            if active >= 4:
                raise Refused('Database export workers are busy. Try again shortly.')
            self.db.execute('INSERT INTO database_export_jobs VALUES (?,?,?,?,?,?,?,?,?,?,?,?)',
                            (job_id, actor, customer, identity, database, db_type,
                             'queued', '', None, now, now, backup_folder))
            self.db.execute('COMMIT')
        except Exception:
            self.db.execute('ROLLBACK')
            raise
        process = None
        try:
            process = subprocess.Popen(['/usr/bin/python3', '-I', str(ACTIVE / 'src/reseller.py'),
                                        '--database-export-job', job_id], stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                       start_new_session=True, close_fds=True, cwd='/')
            ready, _, _ = select.select([process.stdout], [], [], 10)
            if not ready or process.stdout.readline() != b'READY\n':
                raise Refused('Database export worker did not start.')
            process.stdout.close()
        except Exception as exc:
            if process is not None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
            self.db.execute("UPDATE database_export_jobs SET status='failed', message='Database export worker did not start.', updated_at=? WHERE id=?",
                            (int(time.time()), job_id))
            raise Refused('Database export worker did not start.') from exc
        return dict(job_id=job_id, status='running')

    def database_exports(self, actor, request):
        customer = identifier(request.get('customer'), USER, 'customer')
        self.customer(customer, actor)
        self._database_export_reconcile()
        identity = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                   (customer, actor)).fetchone()['identity']
        rows = self.db.execute('SELECT id,database_name,status,message,created_at,updated_at '
                               'FROM database_export_jobs WHERE reseller=? AND customer=? AND identity=? '
                               'ORDER BY created_at DESC LIMIT 10', (actor, customer, identity)).fetchall()
        return dict(customer=customer, jobs=[dict(row) for row in rows])

    def _database_export_source(self, row):
        role, _ = self.actor(row['reseller'])
        if role != 'reseller':
            raise Refused('Reseller access changed.')
        self.customer(row['customer'], row['reseller'])
        if self.account(row['customer'], 'user')[0] != row['identity']:
            raise Refused('Customer identity changed during export.')
        item = self._resource(row['customer'], 'db', row['database_name'])[row['database_name']]
        if item.get('TYPE') != row['db_type']:
            raise Refused('Database type changed during export.')

    def run_database_export_job(self, job_id):
        job_id = identifier(job_id, ARCHIVE_ID, 'database export job')
        lock_path = self._database_export_path(job_id, '.lock')
        lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            if os.name == 'posix':
                fcntl.flock(lock_fd, fcntl.LOCK_EX)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                row = self.db.execute('SELECT * FROM database_export_jobs WHERE id=? AND status=?',
                                      (job_id, 'queued')).fetchone()
                if row is None:
                    raise Refused('Database export job is unavailable.')
                self.db.execute("UPDATE database_export_jobs SET status='running', pid=?, updated_at=? WHERE id=?",
                                (os.getpid(), int(time.time()), job_id))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            os.write(1, b'READY\n')
            output = os.open('/dev/null', os.O_WRONLY)
            try:
                os.dup2(output, 1)
            finally:
                os.close(output)
            part = self._database_export_path(job_id, '.part')
            status, message = 'done', ''
            native = None
            try:
                self._database_export_source(row)
                if str(self._database_backup_location()) != row['backup_folder']:
                    raise Refused('Hestia backup location changed during export.')
                native_stage = self._database_native_stage(row, create=True)
                if native_stage is None:
                    raise Refused('Native database staging is unavailable.')
                fd = os.open(part, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
                try:
                    inherited = tuple(fd for fd in (self.runtime_lock_fd, lock_fd) if fd is not None)
                    native = subprocess.Popen(['/usr/bin/unshare', '--mount', '--propagation', 'private',
                                               '/usr/bin/python3', '-I',
                                               str(Path(__file__).with_name('dump_isolated.py')),
                                               row['backup_folder'], str(native_stage),
                                               str(self.hestia / 'bin/v-dump-database'),
                                               row['customer'], row['database_name']],
                                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                              stderr=subprocess.DEVNULL, pass_fds=inherited,
                                              start_new_session=True, cwd='/')
                    size = 0
                    too_large = False
                    with native.stdout:
                        while True:
                            chunk = native.stdout.read(1024 * 1024)
                            if not chunk:
                                break
                            if size + len(chunk) > 4 * 1024 ** 3:
                                too_large = True
                                continue
                            view = memoryview(chunk)
                            while view:
                                written = os.write(fd, view)
                                view = view[written:]
                            size += len(chunk)
                    os.lseek(fd, 0, os.SEEK_SET)
                    if native.wait() != 0 or too_large or size < 2 or os.read(fd, 2) != b'\x1f\x8b':
                        raise Refused('Native database export failed or exceeded 4 GiB.')
                    os.fsync(fd)
                finally:
                    os.close(fd)
                try:
                    with gzip.open(part, 'rb') as exported:
                        expanded = 0
                        while block := exported.read(1024 * 1024):
                            expanded += len(block)
                            if expanded > 64 * 1024 ** 3:
                                raise Refused('Database export exceeds the verification limit.')
                except (EOFError, gzip.BadGzipFile, OSError) as exc:
                    raise Refused('Native database export is incomplete.') from exc
                self._database_native_cleanup(row)
                self._database_export_source(row)
                os.replace(part, self._database_export_path(job_id, '.sql.gz'))
            except Refused as exc:
                status, message = 'failed', str(exc)
            except (OSError, sqlite3.Error, subprocess.SubprocessError):
                status, message = 'failed', 'Database export failed.'
            if native is not None and native.poll() is None:
                native.stdout.close()
                native.wait()
            if status == 'failed':
                try:
                    self._database_export_cleanup(job_id, include_lock=False)
                except (Refused, OSError):
                    message += ' Staging needs administrator review.'
            self.db.execute('UPDATE database_export_jobs SET status=?, message=?, updated_at=? WHERE id=? AND status=?',
                            (status, message, int(time.time()), job_id, 'running'))
            return 0
        finally:
            os.close(lock_fd)

    def database_download(self, request):
        if not isinstance(request, dict) or request.get('action') != 'database-download':
            raise Refused('Invalid database download request.')
        actor = identifier(request.get('actor'), USER, 'actor')
        role, _ = self.actor(actor)
        if role != 'reseller':
            raise Refused('Reseller access required.')
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        job_id = identifier(request.get('job_id'), ARCHIVE_ID, 'database export job')
        row = self.db.execute('SELECT * FROM database_export_jobs WHERE id=? AND reseller=? AND customer=? AND status=?',
                              (job_id, actor, username, 'done')).fetchone()
        if row is None or row['identity'] != self.account(username, 'user')[0]:
            raise Refused('Database export is unavailable.')
        folder = self._database_export_dir()
        name = job_id + '.sql.gz'
        folder_fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            file_fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=folder_fd)
            try:
                info = os.fstat(file_fd)
                if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1:
                    raise Refused('Database export file is unavailable.')
                if os.read(file_fd, 2) != b'\x1f\x8b':
                    raise Refused('Database export file is invalid.')
                offset, length = download_range(request.get('range'), info.st_size)
                os.lseek(file_fd, offset, os.SEEK_SET)
                filename = row['database_name'] + '.sql.gz'
                sys.stdout.buffer.write(json.dumps(dict(ok=True, size=length, offset=offset,
                                                        total_size=info.st_size,
                                                        filename=filename)).encode('utf-8') + b'\n')
                sys.stdout.buffer.flush()
                remaining = length
                while remaining:
                    block = os.read(file_fd, min(1024 * 1024, remaining))
                    if not block:
                        raise Refused('Database export changed during download.')
                    sys.stdout.buffer.write(block)
                    remaining -= len(block)
                sys.stdout.buffer.flush()
            finally:
                os.close(file_fd)
        finally:
            os.close(folder_fd)
        return 0

    def _confirm(self, request, expected):
        if request.get('confirm') != expected:
            raise Refused('Deletion confirmation does not match.')

    def profile(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        action = request.get('action')
        if action == 'account-view':
            data = self._json_cli('v-list-user', username).get(username)
            if not isinstance(data, dict):
                raise Refused('Customer profile is unavailable.')
            public = {key: data.get(key, '') for key in ('NAME', 'CONTACT', 'PACKAGE', 'SUSPENDED',
                       'WEB_DOMAINS', 'DNS_DOMAINS', 'MAIL_DOMAINS', 'DATABASES', 'CRON_JOBS', 'BACKUPS',
                       'U_DISK', 'U_BANDWIDTH', 'LANGUAGE', 'THEME', 'PREF_UI_SORT')}
            public['LOGIN_USE_IPLIST'] = 'yes' if data.get('LOGIN_USE_IPLIST') == 'yes' else 'no'
            raw_ips = data.get('LOGIN_ALLOW_IPS')
            public['LOGIN_ALLOW_IPS'] = (raw_ips if isinstance(raw_ips, str) and
                                         len(raw_ips) < 400 and
                                         re.fullmatch(r'[0-9., ]*', raw_ips) else '')
            public['TWOFA_ENABLED'] = bool(data.get('TWOFA'))
            return dict(customer=username, profile=public,
                        languages=self._options_cli('v-list-sys-languages'),
                        themes=self._options_cli('v-list-sys-themes'))
        if action != 'account-change':
            raise Refused('Unknown account operation.')
        operation = request.get('operation')
        if operation == 'email':
            email = request.get('email')
            if not isinstance(email, str) or len(email) > 254 or not re.fullmatch(r'[^\s@]+@[^\s@]+\.[^\s@]+', email):
                raise Refused('Invalid email address.')
            self.runner('v-change-user-contact', username, email)
        elif operation == 'name':
            name = request.get('name')
            if not isinstance(name, str) or not (1 <= len(name) <= 100) or any(ord(c) < 32 for c in name):
                raise Refused('Invalid display name.')
            self.runner('v-change-user-name', username, name)
        elif operation == 'password':
            self._run_with_password('v-change-user-password', username, password=self._password(request))
        elif operation in ('language', 'theme'):
            value = self._field(request, operation, re.compile(r'^[a-z0-9-]{1,32}$'))
            command = 'v-list-sys-languages' if operation == 'language' else 'v-list-sys-themes'
            if value not in self._options_cli(command):
                raise Refused('Hestia account option is unavailable.')
            self.runner('v-change-user-' + operation, username, value)
        elif operation == 'sort-order':
            value = request.get('sort_order')
            if value not in ('date', 'name'):
                raise Refused('Invalid customer list sort order.')
            self.runner('v-change-user-sort-order', username, value)
        elif operation == 'login-ips':
            enabled = request.get('enabled')
            if enabled not in ('yes', 'no'):
                raise Refused('Invalid login IP setting.')
            raw = request.get('login_ips', '')
            if not isinstance(raw, str) or len(raw) >= 400:
                raise Refused('Invalid login IP list.')
            if enabled == 'yes':
                entries = [part.strip() for part in raw.split(',')]
                if not 1 <= len(entries) <= 32 or any(not part for part in entries):
                    raise Refused('Enter one to 32 individual IP addresses.')
                try:
                    parsed = [str(ipaddress.IPv4Address(part)) for part in entries]
                except ValueError as exc:
                    raise Refused('Use individual IPv4 addresses, without ranges.') from exc
                if len(parsed) != len(set(parsed)):
                    raise Refused('Login IP addresses must be unique.')
                if len(','.join(parsed)) >= 400:
                    raise Refused('Login IP list is too long for Hestia.')
                self.runner('v-change-user-config-value', username,
                            'LOGIN_ALLOW_IPS', ','.join(parsed))
                self.runner('v-change-user-config-value', username,
                            'LOGIN_USE_IPLIST', 'yes')
            else:
                self.runner('v-change-user-config-value', username,
                            'LOGIN_USE_IPLIST', 'no')
                self.runner('v-change-user-config-value', username,
                            'LOGIN_ALLOW_IPS', '')
        elif operation in ('twofa-enable', 'twofa-show', 'twofa-disable'):
            details = self._json_cli('v-list-user', username).get(username)
            if not isinstance(details, dict):
                raise Refused('Customer 2FA state is unavailable.')
            active = bool(details.get('TWOFA'))
            if operation == 'twofa-enable':
                if active:
                    raise Refused('Customer 2FA is already enabled.')
                self.runner('v-add-user-2fa', username)
                details = self._json_cli('v-list-user', username).get(username)
            elif operation == 'twofa-disable':
                if not active:
                    raise Refused('Customer 2FA is not enabled.')
                self._confirm(request, username)
                self.runner('v-delete-user-2fa', username)
                return dict(customer=username)
            elif not active:
                raise Refused('Customer 2FA is not enabled.')
            if not isinstance(details, dict):
                raise Refused('Customer 2FA setup is unavailable.')
            secret, qrcode = details.get('TWOFA'), details.get('QRCODE')
            if (not isinstance(secret, str) or not re.fullmatch(r'[A-Z2-7]{16,128}', secret)
                    or not isinstance(qrcode, str) or len(qrcode) > 131072
                    or not re.fullmatch(r'data:image/(?:svg\+xml|png);base64,[A-Za-z0-9+/=]+', qrcode)):
                raise Refused('Customer 2FA setup is unavailable.')
            return dict(customer=username, twofa_setup=dict(secret=secret, qrcode=qrcode))
        else:
            raise Refused('Unsupported account operation.')
        return dict(customer=username)

    def api_keys(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        action = request.get('action')
        config = self._json_cli('v-list-sys-config').get('config')
        if not isinstance(config, dict):
            raise Refused('Hestia API configuration is unavailable.')
        try:
            available = int(config.get('API_SYSTEM', 0)) >= 2
        except (TypeError, ValueError) as exc:
            raise Refused('Hestia API configuration is unavailable.') from exc
        if not available:
            if action == 'api-list':
                return dict(customer=username, available=False, keys={}, permissions=[])
            raise Refused('Customer API access is disabled by the Hestia administrator.')
        apis = self._json_cli('v-list-apis')
        permissions = sorted(name for name, item in apis.items()
                             if isinstance(name, str) and
                             re.fullmatch(r'[a-z][a-z0-9-]{0,63}', name) and
                             isinstance(item, dict) and item.get('ROLE') == 'user')
        if action == 'api-list':
            rows = self._json_cli('v-list-access-keys', username)
            if len(rows) > 200:
                raise Refused('Too many customer access keys.')
            keys = {}
            for key_id, item in rows.items():
                if (not isinstance(key_id, str) or not re.fullmatch(r'[A-Za-z0-9]{20}', key_id)
                        or not isinstance(item, dict) or item.get('USER') != username):
                    raise Refused('Unexpected customer access key list.')
                selected = item.get('PERMISSIONS')
                if (not isinstance(selected, list) or len(selected) > 32 or
                        not all(isinstance(value, str) and
                                re.fullmatch(r'[a-z][a-z0-9-]{0,63}', value)
                                for value in selected)):
                    raise Refused('Unexpected customer access key permissions.')
                keys[key_id] = dict(permissions=selected,
                                    comment=item.get('COMMENT', '') if isinstance(item.get('COMMENT'), str) else '',
                                    date=item.get('DATE', '') if isinstance(item.get('DATE'), str) else '')
            return dict(customer=username, available=True, keys=keys, permissions=permissions)
        if action == 'api-create':
            selected = request.get('api_permissions')
            if (not isinstance(selected, list) or not 1 <= len(selected) <= 16 or
                    not all(isinstance(value, str) and value in permissions for value in selected)
                    or len(selected) != len(set(selected))):
                raise Refused('Select one or more available customer API permissions.')
            comment = request.get('api_comment', '')
            if (not isinstance(comment, str) or
                    (comment and not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,64}[A-Za-z0-9]', comment))):
                raise Refused('Invalid access key comment.')
            detail = self._json_cli('v-add-access-key', username, ','.join(selected), comment)
        elif action in ('api-show', 'api-delete'):
            key_id = self._field(request, 'access_key', re.compile(r'^[A-Za-z0-9]{20}$'))
            rows = self._json_cli('v-list-access-keys', username)
            if key_id not in rows or not isinstance(rows[key_id], dict) or rows[key_id].get('USER') != username:
                raise Refused('Access key does not belong to this customer.')
            detail = self._json_cli('v-list-access-key', key_id)
            if detail.get('USER') != username or detail.get('ACCESS_KEY_ID') != key_id:
                raise Refused('Access key ownership changed.')
            if action == 'api-delete':
                self._confirm(request, key_id)
                self.runner('v-delete-access-key', key_id)
                return dict(customer=username)
        else:
            raise Refused('Unknown customer API action.')
        key_id = detail.get('ACCESS_KEY_ID')
        secret = detail.get('SECRET_ACCESS_KEY')
        if (detail.get('USER') != username or not isinstance(key_id, str) or
                not re.fullmatch(r'[A-Za-z0-9]{20}', key_id) or
                not isinstance(secret, str) or
                not re.fullmatch(r'[A-Za-z0-9_=-]{40}', secret)):
            raise Refused('Customer access key details are unavailable.')
        return dict(customer=username, api_secret=dict(id=key_id, secret=secret))

    def _ssh_list(self, username):
        raw = self.runner('v-list-user-ssh-key', username, 'plain')
        if not isinstance(raw, str) or len(raw.encode('utf-8')) > 128 * 1024:
            raise Refused('SSH key list is unavailable or too large.')
        keys = []
        for line in raw.splitlines():
            if '\t' not in line or len(keys) >= 100:
                raise Refused('Unexpected Hestia SSH key list.')
            key_id, fingerprint = line.split('\t', 1)
            if (not key_id or len(key_id) > 200 or any(ord(char) < 32 for char in key_id)
                    or not re.fullmatch(r'(?:SHA256|MD5):[A-Za-z0-9+/=:]{16,256}', fingerprint)):
                raise Refused('Unexpected Hestia SSH key entry.')
            keys.append(dict(id=key_id, fingerprint=fingerprint))
        return keys

    def ssh_keys(self, actor, request):
        username = identifier(request.get('customer'), USER, 'customer')
        self.customer(username, actor)
        action = request.get('action')
        keys = self._ssh_list(username)
        if action == 'ssh-list':
            return dict(customer=username, keys=keys)
        if action == 'ssh-add':
            value = request.get('ssh_key')
            match = (re.fullmatch(r'([A-Za-z0-9._@+-]{3,80}) ([A-Za-z0-9+/=]{40,8192}) '
                                  r'([A-Za-z0-9._@+-]{1,64})', value)
                     if isinstance(value, str) else None)
            if not match:
                raise Refused('Enter one SSH public key with a simple, unique comment.')
            key_id = match.group(3)
            if any(item['id'] == key_id for item in keys):
                raise Refused('SSH key comment already exists.')
            self.runner('v-add-user-ssh-key', username, value)
            if not any(item['id'] == key_id for item in self._ssh_list(username)):
                raise Refused('Hestia did not list the new SSH key.')
            return dict(customer=username, key_id=key_id)
        if action == 'ssh-delete':
            key_id = request.get('key_id')
            if not isinstance(key_id, str) or not re.fullmatch(r'[A-Za-z0-9._@+-]{1,64}', key_id):
                raise Refused('Invalid SSH key ID.')
            if sum(item['id'] == key_id for item in keys) != 1:
                raise Refused('SSH key is unavailable or ambiguous.')
            self._confirm(request, key_id)
            self.runner('v-delete-user-ssh-key', username, key_id)
            if any(item['id'] == key_id for item in self._ssh_list(username)):
                raise Refused('Hestia did not remove the SSH key.')
            return dict(customer=username, key_id=key_id)
        raise Refused('Unsupported SSH key operation.')

    def inventory(self, actor, role, record):
        if role == 'admin':
            resellers = []
            for row in self.db.execute('SELECT * FROM resellers ORDER BY username'):
                try:
                    self.reseller(row['username'])
                    status = 'active'
                except Refused:
                    status = 'identity_changed'
                count = self.db.execute('SELECT COUNT(*) FROM customers WHERE reseller=?', (row['username'],)).fetchone()[0]
                customers = [item['username'] for item in self.db.execute(
                    'SELECT username FROM customers WHERE reseller=? ORDER BY username', (row['username'],))]
                resellers.append(dict(username=row['username'], allowed_packages=json.loads(row['allowed_packages']),
                                      max_users=row['max_users'], customer_count=count, customers=customers,
                                      status=status))
            stale_customers = []
            for row in self.db.execute('SELECT * FROM customers ORDER BY username'):
                status = self.stale_customer_status(row)
                if status != 'active':
                    stale_customers.append(dict(username=row['username'], reseller=row['reseller'],
                                                status=status))
            return dict(role='admin', packages=self.packages(), services=self.services(),
                        resellers=resellers, pending_operations=self._pending_view(),
                        stale_customers=stale_customers,
                        pending_web_ip_changes=self._pending_web_ip_view(),
                        pending_dkim_changes=self._pending_dkim_view())
        reseller = self.reseller(actor)
        customers = []
        for row in self.db.execute('SELECT * FROM customers WHERE reseller=? ORDER BY username', (actor,)):
            try:
                fields = self.customer(row['username'], actor)
                customers.append(dict(username=row['username'], package=fields.get('PACKAGE', ''),
                                      suspended=fields.get('SUSPENDED') == 'yes', status='active',
                                      name=fields.get('NAME', ''), email=fields.get('CONTACT', ''),
                                      ips=fields.get('IP_OWNED', '0'),
                                      disk_used=fields.get('U_DISK', '0'),
                                      disk_limit=fields.get('DISK_QUOTA', 'unlimited'),
                                      bandwidth_used=fields.get('U_BANDWIDTH', '0'),
                                      bandwidth_limit=fields.get('BANDWIDTH', 'unlimited'),
                                      web_count=fields.get('U_WEB_DOMAINS', '0'),
                                      dns_count=fields.get('U_DNS_DOMAINS', '0'),
                                      mail_count=fields.get('U_MAIL_DOMAINS', '0'),
                                      db_count=fields.get('U_DATABASES', '0'),
                                      cron_count=fields.get('U_CRON_JOBS', '0'),
                                      backup_count=fields.get('U_BACKUPS', '0')))
            except Refused:
                pending = self._pending(row['username'])
                web_ip_pending = self.db.execute('SELECT 1 FROM web_ip_changes WHERE customer=?',
                                                  (row['username'],)).fetchone()
                dkim_pending = self.db.execute('SELECT 1 FROM mail_dkim_changes WHERE customer=?',
                                                (row['username'],)).fetchone()
                status = ('web_ip_pending' if web_ip_pending else
                          'dkim_pending' if dkim_pending else
                          'deletion_pending' if pending and pending['kind'] == 'delete-customer'
                          else 'identity_changed')
                customers.append(dict(username=row['username'], package='', suspended=False, status=status))
        return dict(role='reseller', reseller=actor, services=self.services(),
                    allowed_packages=json.loads(reseller['allowed_packages']),
                    max_users=reseller['max_users'], customers=customers,
                    pending_operations=self._pending_view(actor),
                    pending_web_ip_changes=self._pending_web_ip_view(actor),
                    pending_dkim_changes=self._pending_dkim_view(actor))

    def dispatch(self, request):
        action = request.get('action') if isinstance(request, dict) else None
        # WEB IP and DKIM selector changes acquire this lock internally and
        # repeat the ownership check before journaling their native changes.
        internally_locked = action == 'resource-change' and (
            (request.get('kind') == 'web' and request.get('operation') == 'ip-change') or
            (request.get('kind') == 'mail' and request.get('operation') == 'dkim-selector-change'))
        customer_action = action in (
            'transfer-customer', 'delete-customer', 'file-manager-open',
            'change-package', 'suspend', 'unsuspend',
            'database-sso', 'database-export-start', 'database-exports',
            'account-view', 'account-change', 'certificate-show',
            'terminal-status', 'terminal-open', 'terminal-read', 'terminal-write',
            'terminal-resize', 'terminal-close',
            'api-list', 'api-create', 'api-show', 'api-delete',
            'ssh-list', 'ssh-add', 'ssh-delete',
            'cron-list', 'cron-add', 'cron-change', 'cron-delete', 'cron-suspend', 'cron-unsuspend',
            'cron-notifications-enable', 'cron-notifications-disable') or (
                action in ('resource-list', 'resource-change') and not internally_locked)
        if isinstance(request, dict) and customer_action:
            username = identifier(request.get('customer'), USER, 'customer')
            actor = identifier(request.get('actor'), USER, 'actor')
            role, _ = self.actor(actor)
            if action == 'transfer-customer':
                if role != 'admin':
                    raise Refused('Administrator access required.')
            else:
                if role != 'reseller':
                    raise Refused('Reseller access required.')
                self.customer(username, actor)
            with self._customer_change_lock(username):
                if action in ('transfer-customer', 'delete-customer',
                              'change-package', 'suspend'):
                    with self._file_manager_request_gate():
                        if action == 'transfer-customer':
                            with self._ownership_map_lock(exclusive=True):
                                return self._dispatch(request)
                        return self._dispatch(request)
                return self._dispatch(request)
        if isinstance(request, dict) and action in ('inventory', 'resource-list-all'):
            # Transfers take the exclusive side before changing a relation.
            with self._ownership_map_lock():
                return self._dispatch(request)
        return self._dispatch(request)

    def _dispatch(self, request):
        if not isinstance(request, dict):
            raise Refused('Invalid request.')
        action = request.get('action')
        if not isinstance(action, str) or not (1 <= len(action) <= 64):
            raise Refused('Invalid action.')
        actor = identifier(request.get('actor'), USER, 'actor')
        role, record = self.actor(actor)
        if action == 'status':
            return dict(role=role)
        if action == 'inventory':
            return self.inventory(actor, role, record)
        if action == 'detach-stale-customer':
            if role != 'admin':
                raise Refused('Administrator access required.')
            return self.detach_stale_customer(request)
        if action == 'recover-web-ip':
            return self._recover_web_ip(actor, role, request)
        if action == 'recover-dkim':
            return self._recover_dkim(actor, role, request)
        if action == 'recover-creation':
            if role != 'admin':
                raise Refused('Administrator access required.')
            return self._recover_creation(request)
        if action == 'recover-deletion':
            if role != 'admin':
                raise Refused('Administrator access required.')
            return self._recover_deletion(request)
        if action in ('create-reseller', 'update-reseller'):
            if role != 'admin':
                raise Refused('Administrator access required.')
            username = identifier(request.get('reseller'), USER, 'reseller')
            allowed = self.allowed(request.get('allowed_packages'))
            max_users = request.get('max_users')
            if type(max_users) is not int or not (1 <= max_users <= 100000):
                raise Refused('Invalid customer limit.')
            if action == 'create-reseller':
                self._create_reseller(request, username, allowed, max_users)
                return dict(reseller=username)
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.reseller(username)
                count = self.db.execute('SELECT COUNT(*) FROM customers WHERE reseller=?', (username,)).fetchone()[0]
                pending = self.db.execute("SELECT payload FROM operations WHERE kind='create-customer' AND reseller=?",
                                          (username,)).fetchall()
                if max_users < count + len(pending):
                    raise Refused('Limit is below the current or pending customer count.')
                if any(json.loads(row['payload'])['package'] not in allowed for row in pending):
                    raise Refused('Pending customer creation uses a package being removed.')
                self.db.execute('UPDATE resellers SET allowed_packages=?, max_users=? WHERE username=?',
                                (json.dumps(allowed), max_users, username))
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            return dict(reseller=username)
        if action in ('transfer-customer', 'remove-reseller'):
            if role != 'admin':
                raise Refused('Administrator access required.')
            self.db.execute('BEGIN IMMEDIATE')
            try:
                if action == 'transfer-customer':
                    username = identifier(request.get('customer'), USER, 'customer')
                    source = identifier(request.get('reseller'), USER, 'source reseller')
                    destination = identifier(request.get('destination'), USER, 'destination reseller')
                    if source == destination:
                        raise Refused('Choose another reseller.')
                    fields = self.customer(username, source)
                    self._database_export_reconcile()
                    if self._database_export_busy(username):
                        raise Refused('Wait for the database export before transferring the account.')
                    if self._customer_backup_queued(username):
                        raise Refused('Wait for queued Hestia backup tasks before transferring the account.')
                    self._terminal_close_customer(username)
                    target = self.reseller(destination)
                    if self.account(destination, 'user')[1].get('SUSPENDED') == 'yes':
                        raise Refused('Destination reseller is suspended.')
                    if fields.get('PACKAGE') not in json.loads(target['allowed_packages']):
                        raise Refused('Customer package is not approved for destination reseller.')
                    count = self.db.execute('SELECT COUNT(*) FROM customers WHERE reseller=?',
                                            (destination,)).fetchone()[0]
                    count += self.db.execute("SELECT COUNT(*) FROM operations WHERE kind='create-customer' AND reseller=?",
                                             (destination,)).fetchone()[0]
                    if count >= target['max_users']:
                        raise Refused('Destination customer limit reached.')
                    for job in self.db.execute('SELECT * FROM archive_jobs WHERE customer=? AND reseller=?',
                                               (username, source)).fetchall():
                        if 'staging needs administrator review' in job['message'].lower():
                            raise Refused('Archive staging needs administrator review before transfer.')
                    self.db.execute('DELETE FROM archive_jobs WHERE customer=? AND reseller=?',
                                    (username, source))
                    for job in self.db.execute('SELECT id FROM database_export_jobs WHERE customer=? AND reseller=?',
                                               (username, source)).fetchall():
                        self._database_export_cleanup(job['id'])
                    identity = self.db.execute('SELECT identity FROM customers WHERE username=? AND reseller=?',
                                               (username, source)).fetchone()['identity']
                    self._retire_file_manager_context(source, username, identity)
                    self.db.execute('DELETE FROM database_export_jobs WHERE customer=? AND reseller=?',
                                    (username, source))
                    self.db.execute('UPDATE customers SET reseller=? WHERE username=? AND reseller=?',
                                    (destination, username, source))
                    result = dict(customer=username, reseller=destination)
                else:
                    username = identifier(request.get('reseller'), USER, 'reseller')
                    self._confirm(request, username)
                    count = self.db.execute('SELECT COUNT(*) FROM customers WHERE reseller=?',
                                            (username,)).fetchone()[0]
                    pending = self.db.execute('SELECT COUNT(*) FROM operations WHERE reseller=?',
                                              (username,)).fetchone()[0]
                    if count or pending:
                        raise Refused('Transfer or delete all customers before removing reseller access.')
                    changed = self.db.execute('DELETE FROM resellers WHERE username=?', (username,)).rowcount
                    if not changed:
                        raise Refused('Reseller does not exist.')
                    result = dict(reseller=username, native_account_retained=True)
                self.db.execute('COMMIT')
                return result
            except Exception:
                self.db.execute('ROLLBACK')
                raise
        if role != 'reseller':
            raise Refused('Reseller access required.')
        if action in ('file-manager-open', 'file-manager-access'):
            return self.file_manager_access(actor, request, action == 'file-manager-open')
        if action == 'create-customer':
            return self._create_customer(actor, request)
        if action == 'delete-customer':
            return self._delete_customer(actor, request)
        if action in ('terminal-status', 'terminal-open', 'terminal-read', 'terminal-write',
                      'terminal-resize', 'terminal-close'):
            return self.terminal(actor, request)
        if action in ('resource-list', 'resource-change', 'certificate-show'):
            return self.resources(actor, request)
        if action == 'resource-list-all':
            return self.aggregate_resources(actor, request)
        if action == 'database-export-start':
            return self.database_export_start(actor, request)
        if action == 'database-sso':
            return self.database_sso(actor, request)
        if action == 'database-exports':
            return self.database_exports(actor, request)
        if action.startswith('fs-'):
            raise Refused('The old Files API has been retired. Use Hestia File Manager.')
        if action in ('account-view', 'account-change'):
            return self.profile(actor, request)
        if action in ('api-list', 'api-create', 'api-show', 'api-delete'):
            return self.api_keys(actor, request)
        if action in ('ssh-list', 'ssh-add', 'ssh-delete'):
            return self.ssh_keys(actor, request)
        if action in ('cron-list', 'cron-add', 'cron-change', 'cron-delete', 'cron-suspend',
                      'cron-unsuspend', 'cron-notifications-enable', 'cron-notifications-disable'):
            username = identifier(request.get('customer'), USER, 'customer')
            self.customer(username, actor)
            if action in ('cron-list', 'cron-notifications-enable', 'cron-notifications-disable'):
                user_data = self._json_cli('v-list-user', username).get(username)
                if not isinstance(user_data, dict) or user_data.get('CRON_REPORTS') not in ('yes', 'no'):
                    raise Refused('Customer CRON notification state is unavailable.')
            if action == 'cron-list':
                raw = self.runner('v-list-cron-jobs', username, 'json')
                try:
                    jobs = json.loads(raw)
                except (TypeError, ValueError) as exc:
                    raise Refused('Could not read Hestia cron jobs.') from exc
                if not isinstance(jobs, dict) or len(jobs) > 10000:
                    raise Refused('Unexpected Hestia cron response.')
                commands = self.cron_commands(username)
                visible = {}
                for job_id, item in jobs.items():
                    if (not isinstance(job_id, str) or
                            not re.fullmatch(r'[1-9][0-9]{0,8}', job_id) or
                            not isinstance(item, dict)):
                        raise Refused('Unexpected Hestia cron response.')
                    fields = {}
                    for field in ('MIN', 'HOUR', 'DAY', 'MONTH', 'WDAY', 'CMD', 'SUSPENDED'):
                        value = commands[job_id] if field == 'CMD' and job_id in commands else item.get(field, '')
                        if not isinstance(value, str) or len(value) > 8192:
                            raise Refused('Unexpected Hestia cron response.')
                        fields[field] = value
                    visible[job_id] = fields
                return dict(customer=username, jobs=visible,
                            notifications_enabled=user_data['CRON_REPORTS'] == 'yes')
            if action in ('cron-notifications-enable', 'cron-notifications-disable'):
                desired = 'yes' if action == 'cron-notifications-enable' else 'no'
                if user_data['CRON_REPORTS'] != desired:
                    self.runner('v-add-cron-reports' if desired == 'yes'
                                else 'v-delete-cron-reports', username)
                return dict(customer=username)
            if action == 'cron-add':
                self.runner('v-add-cron-job', username, *self.cron_schedule(request))
            else:
                job = self.cron_job(request)
                if action == 'cron-change':
                    self.runner('v-change-cron-job', username, job, *self.cron_schedule(request))
                elif action == 'cron-delete':
                    if request.get('confirm') != job:
                        raise Refused('Cron deletion confirmation does not match.')
                    self.runner('v-delete-cron-job', username, job)
                elif action == 'cron-suspend':
                    self.runner('v-suspend-cron-job', username, job)
                else:
                    self.runner('v-unsuspend-cron-job', username, job)
            return dict(customer=username)
        self.db.execute('BEGIN IMMEDIATE')
        try:
            reseller = self.reseller(actor)
            allowed = json.loads(reseller['allowed_packages'])
            if action in ('change-package', 'suspend', 'unsuspend'):
                username = identifier(request.get('customer'), USER, 'customer')
                fields = self.customer(username, actor)
                if action == 'change-package':
                    package = self.package(request.get('package'))
                    if package not in allowed:
                        raise Refused('Package is not allowed for this reseller.')
                    self.runner('v-change-user-package', username, package)
                elif action == 'suspend' and fields.get('SUSPENDED') != 'yes':
                    self._terminal_close_customer(username)
                    self.runner('v-suspend-user', username)
                elif action == 'unsuspend' and fields.get('SUSPENDED') == 'yes':
                    self.runner('v-unsuspend-user', username)
                result = dict(customer=username)
            else:
                raise Refused('Unknown action.')
            self.db.execute('COMMIT')
            return result
        except Exception:
            self.db.execute('ROLLBACK')
            raise


def main():
    if os.geteuid() != 0:
        print(json.dumps(dict(ok=False, error='Root execution required.')))
        return 1
    try:
        if len(sys.argv) == 3 and sys.argv[1] == '--database-export-job':
            with runtime_lock() as lock_fd:
                service = Service()
                service.runtime_lock_fd = lock_fd
                service.connect()
                return service.run_database_export_job(sys.argv[2])
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536:
            raise Refused('Request is too large.')
        request = json.loads(raw)
        with runtime_lock() as lock_fd:
            service = Service()
            service.runtime_lock_fd = lock_fd
            service.connect()
            if sys.argv[1:] in (['--backup-download'], ['--web-log-download'],
                                ['--database-download'], ['--site-download']):
                return service.stream_download(request, sys.argv[1])
            if sys.argv[1:]:
                raise Refused('Unsupported command mode.')
            response = service.dispatch(request)
            print(json.dumps(dict(ok=True, **response), ensure_ascii=False))
            return 0
    except (Refused, ValueError, sqlite3.Error) as exc:
        print(json.dumps(dict(ok=False, error=str(exc)), ensure_ascii=False))
        return 1
    except (OSError, subprocess.TimeoutExpired):
        print(json.dumps(dict(ok=False, error='Hestia operation is unavailable.')))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
