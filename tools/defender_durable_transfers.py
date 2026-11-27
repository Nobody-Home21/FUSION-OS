#!/usr/bin/env python3
"""DefenderOS offline/host file operations reference backend (POSIX only).

Uses SQLite FULL-sync WAL, no-follow openat traversal, temporary destination files,
verified resumable copy, collision-safe hard-link publication, undo, and manual
review on uncertain interrupted commits. This does NOT run inside the guest.
Run against a stopped/offline or otherwise exclusively controlled file tree.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import uuid

CHUNK = 256 * 1024
STATES = ('queued', 'running', 'paused', 'canceled', 'committing',
          'published', 'completed', 'skipped', 'failed', 'manual-review', 'undone')
O_DIR = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
O_FILE = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC


def safe_parts(path: str, directory: bool = False) -> tuple[str, ...]:
    if not isinstance(path, str) or '\\' in path or '\x00' in path or path.startswith('/'):
        raise ValueError('Paths must be relative POSIX paths with no backslashes')
    if not path and directory:
        return ()
    items = path.split('/')
    if not items or any(p in ('', '.', '..') or len(p.encode()) > 255 for p in items):
        raise ValueError('Unsafe path component')
    return tuple(items)


def _walk(root_fd: int, pieces: tuple[str, ...]) -> int:
    fd = os.dup(root_fd)
    try:
        for part in pieces:
            child = os.open(part, O_DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


@contextmanager
def open_parent(root_fd: int, relative: str):
    parts = safe_parts(relative)
    fd = _walk(root_fd, parts[:-1])
    try:
        yield fd, parts[-1]
    finally:
        os.close(fd)


def sha_fd(fd: int, size: int) -> str:
    sha = hashlib.sha256()
    offset = 0
    while offset < size:
        data = os.pread(fd, min(CHUNK, size - offset), offset)
        if not data:
            raise OSError('Unexpected EOF during verification')
        sha.update(data)
        offset += len(data)
    return sha.hexdigest()


def fsync_dir(fd: int) -> None:
    os.fsync(fd)


def checked_source(fd: int, job: sqlite3.Row) -> os.stat_result:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns) != (
        job['src_dev'], job['src_ino'], job['src_size'], job['src_mtime_ns']
    ):
        raise ValueError('Source changed since job submission: manual resubmission required')
    return st


class InterruptedForTest(BaseException):
    """For repeatable power-loss/restart testing (not a production control)."""


class TransferService:
    def __init__(self, root: Path, database: Path):
        if os.name != 'posix' or not hasattr(os, 'O_NOFOLLOW'):
            raise RuntimeError('Requires POSIX openat and O_NOFOLLOW semantics')
        if root.is_symlink() or not root.is_dir():
            raise ValueError('Root must be a real directory')
        if database.is_symlink() or not database.parent.is_dir():
            raise ValueError('Database location must have a real existing parent')
        self.root = root.absolute()
        self.database = database.absolute()
        self.root_fd = os.open(self.root, O_DIR)
        self.db = sqlite3.connect(self.database, timeout=30, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('PRAGMA busy_timeout=30000')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS jobs(
                id TEXT PRIMARY KEY, kind TEXT NOT NULL, source TEXT NOT NULL,
                dest_dir TEXT NOT NULL, policy TEXT NOT NULL,
                src_dev INTEGER NOT NULL, src_ino INTEGER NOT NULL,
                src_size INTEGER NOT NULL, src_mtime_ns INTEGER NOT NULL,
                bytes_done INTEGER NOT NULL DEFAULT 0, state TEXT NOT NULL,
                digest TEXT, target_name TEXT, target_dev INTEGER, target_ino INTEGER,
                error TEXT NOT NULL DEFAULT '', created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
            CREATE INDEX IF NOT EXISTS jobs_state_idx ON jobs(state);
        ''')

    def close(self) -> None:
        self.db.close()
        os.close(self.root_fd)

    @contextmanager
    def worker_lock(self):
        lock_path = str(self.database) + '.worker.lock'
        if os.path.islink(lock_path):
            raise ValueError('Worker lock may not be a symlink')
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def set_state(self, job_id: str, state: str, **fields):
        if state not in STATES:
            raise ValueError('Unknown transfer state')
        values = dict(fields, state=state)
        if any(k not in {'state','bytes_done','digest','target_name','target_dev','target_ino','error'} for k in values):
            raise ValueError('Invalid state field')
        assignment = ', '.join(f'{k}=?' for k in values) + ', updated=CURRENT_TIMESTAMP'
        self.db.execute(f'UPDATE jobs SET {assignment} WHERE id=?', (*values.values(), job_id))

    def get(self, job_id: str) -> sqlite3.Row:
        row = self.db.execute('SELECT * FROM jobs WHERE id=?', (job_id,)).fetchone()
        if row is None:
            raise ValueError('Unknown job')
        return row

    def submit(self, source: str, dest_dir: str, kind='copy', policy='fail') -> str:
        if kind not in ('copy', 'move') or policy not in ('fail', 'skip', 'keep-both'):
            raise ValueError('Unsupported operation or collision policy')
        safe_parts(source)
        safe_parts(dest_dir, directory=True)
        with open_parent(self.root_fd, source) as (pfd, name):
            src = os.open(name, O_FILE, dir_fd=pfd)
            try:
                st = os.fstat(src)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError('Only regular files are currently supported')
            finally:
                os.close(src)
        dfd = _walk(self.root_fd, safe_parts(dest_dir, directory=True))
        os.close(dfd)
        job_id = uuid.uuid4().hex
        self.db.execute('''INSERT INTO jobs
            (id,kind,source,dest_dir,policy,src_dev,src_ino,src_size,src_mtime_ns,state)
            VALUES(?,?,?,?,?,?,?,?,?, 'queued')''',
            (job_id, kind, source, dest_dir, policy, st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
        return job_id

    def control(self, job_id: str, action: str) -> None:
        job = self.get(job_id)
        if action == 'pause' and job['state'] in ('queued', 'running'):
            self.set_state(job_id, 'paused')
        elif action == 'resume' and job['state'] == 'paused':
            self.set_state(job_id, 'queued')
        elif action == 'cancel' and job['state'] in ('queued', 'running', 'paused'):
            self.set_state(job_id, 'canceled')
        elif action == 'retry' and job['state'] == 'failed':
            self.set_state(job_id, 'queued', error='')
        else:
            raise ValueError('Operation not permitted for current job state')

    @staticmethod
    def stage_name(job: sqlite3.Row) -> str:
        return '.dop-' + job['id'] + '.part'

    def _checkpoint(self, job_id: str, offset: int, fd: int) -> str:
        # Storage fsync BEFORE SQLite checkpoint: DB cannot claim unwritten bytes.
        os.fsync(fd)
        # Do not overwrite a concurrent pause/cancel request when recording bytes.
        self.db.execute('UPDATE jobs SET bytes_done=?, updated=CURRENT_TIMESTAMP WHERE id=?',
                        (offset, job_id))
        return self.get(job_id)['state']

    def _job_run(self, job_id: str, crash_after_bytes: int | None = None) -> dict:
        job = self.get(job_id)
        if job['state'] not in ('queued', 'running'):
            raise ValueError('Job must be queued or recovered from interruption')
        with open_parent(self.root_fd, job['source']) as (sdir, sname):
            src = os.open(sname, O_FILE, dir_fd=sdir)
            try:
                checked_source(src, job)
                ddir = _walk(self.root_fd, safe_parts(job['dest_dir'], directory=True))
                try:
                    stage_name = self.stage_name(job)
                    flags = os.O_RDWR | os.O_CREAT | os.O_CLOEXEC | os.O_NOFOLLOW
                    stage = os.open(stage_name, flags, 0o600, dir_fd=ddir)
                    try:
                        stg = os.fstat(stage)
                        if not stat.S_ISREG(stg.st_mode) or stg.st_nlink != 1:
                            raise ValueError('Unsafe staging file')
                        offset = job['bytes_done']
                        if stg.st_size < offset:
                            raise ValueError('Staging file shorter than committed checkpoint')
                        os.ftruncate(stage, offset)
                        pos = 0
                        while pos < offset:
                            take = min(CHUNK, offset - pos)
                            if os.pread(src, take, pos) != os.pread(stage, take, pos):
                                raise ValueError('Staging prefix differs from source; refusing resume')
                            pos += take
                        self.set_state(job_id, 'running')
                        while offset < job['src_size']:
                            state = self.get(job_id)['state']
                            if state == 'paused':
                                os.fsync(stage)
                                return dict(id=job_id, state='paused', bytes_done=offset)
                            if state == 'canceled':
                                os.unlink(stage_name, dir_fd=ddir)
                                fsync_dir(ddir)
                                return dict(id=job_id, state='canceled')
                            data = os.pread(src, min(CHUNK, job['src_size'] - offset), offset)
                            if not data:
                                raise OSError('Early EOF from source')
                            if os.pwrite(stage, data, offset) != len(data):
                                raise OSError('Short staging write')
                            offset += len(data)
                            self._checkpoint(job_id, offset, stage)
                            if crash_after_bytes is not None and offset >= crash_after_bytes:
                                raise InterruptedForTest('Simulated process crash after durable checkpoint')
                        checked_source(src, job)
                        source_digest = sha_fd(src, job['src_size'])
                        stage_digest = sha_fd(stage, job['src_size'])
                        if source_digest != stage_digest:
                            raise ValueError('SHA-256 copy verification failed')
                        checked_source(src, job)
                        if self.get(job_id)['state'] == 'canceled':
                            os.unlink(stage_name, dir_fd=ddir)
                            fsync_dir(ddir)
                            return dict(id=job_id, state='canceled')
                        # The SQLite commit intent precedes the hard-link publish.
                        basename = safe_parts(job['source'])[-1]
                        selected = None
                        for attempt in range(0, 100):
                            proposal = basename if attempt == 0 else f'{basename} ({attempt})'
                            if len(proposal.encode()) > 255:
                                continue
                            if attempt and job['policy'] != 'keep-both':
                                break
                            self.set_state(job_id, 'committing', digest=source_digest, target_name=proposal)
                            try:
                                os.link(stage_name, proposal, src_dir_fd=ddir, dst_dir_fd=ddir,
                                        follow_symlinks=False)
                                selected = proposal
                                fsync_dir(ddir)
                                break
                            except FileExistsError:
                                if job['policy'] == 'skip':
                                    os.unlink(stage_name, dir_fd=ddir)
                                    fsync_dir(ddir)
                                    self.set_state(job_id, 'skipped')
                                    return dict(id=job_id, state='skipped')
                                if job['policy'] == 'fail':
                                    os.unlink(stage_name, dir_fd=ddir)
                                    fsync_dir(ddir)
                                    self.set_state(job_id, 'failed', error='Destination already exists')
                                    return dict(id=job_id, state='failed', error='Destination already exists')
                        if selected is None:
                            os.unlink(stage_name, dir_fd=ddir)
                            fsync_dir(ddir)
                            self.set_state(job_id, 'failed', error='No safe collision-free name')
                            return dict(id=job_id, state='failed')
                        published_st = os.stat(selected, dir_fd=ddir, follow_symlinks=False)
                        self.set_state(job_id, 'published', target_dev=published_st.st_dev,
                                       target_ino=published_st.st_ino, target_name=selected)
                        os.unlink(stage_name, dir_fd=ddir)
                        fsync_dir(ddir)
                        if job['kind'] == 'move':
                            checked_source(src, job)
                            if sha_fd(src, job['src_size']) != source_digest:
                                self.set_state(job_id, 'manual-review', error='Source changed after publish; two copies retained')
                                return dict(id=job_id, state='manual-review')
                            os.unlink(sname, dir_fd=sdir)
                            fsync_dir(sdir)
                        self.set_state(job_id, 'completed')
                        return dict(id=job_id, state='completed', sha256=source_digest,
                                    destination='/'.join(p for p in (job['dest_dir'], selected) if p))
                    finally:
                        os.close(stage)
                finally:
                    os.close(ddir)
            finally:
                os.close(src)

    def run(self, job_id: str, crash_after_bytes: int | None = None) -> dict:
        with self.worker_lock():
            try:
                return self._job_run(job_id, crash_after_bytes)
            except InterruptedForTest:
                raise
            except Exception as exc:
                state = self.get(job_id)['state']
                if state == 'committing' or state == 'published':
                    self.set_state(job_id, 'manual-review', error=str(exc))
                elif state not in ('canceled', 'paused'):
                    self.set_state(job_id, 'failed', error=str(exc))
                return dict(id=job_id, state=self.get(job_id)['state'], error=str(exc))

    def recover(self) -> list[dict]:
        """Do not delete files or sources automatically following uncertain commits."""
        results = []
        with self.worker_lock():
            records = self.db.execute("SELECT * FROM jobs WHERE state IN ('running','committing','published')").fetchall()
            for job in records:
                state = job['state']
                if state == 'running':
                    self.set_state(job['id'], 'queued', error='Recovered interrupted transfer; prefix verified on next run')
                elif state == 'committing':
                    dfd = _walk(self.root_fd, safe_parts(job['dest_dir'], directory=True))
                    try:
                        try:
                            part = os.stat(self.stage_name(job), dir_fd=dfd, follow_symlinks=False)
                            final = os.stat(job['target_name'], dir_fd=dfd, follow_symlinks=False)
                            same = (part.st_dev, part.st_ino) == (final.st_dev, final.st_ino)
                        except FileNotFoundError:
                            same = False
                        if same and stat.S_ISREG(final.st_mode) and stat.S_ISREG(part.st_mode) and \
                                final.st_size == job['src_size']:
                            checked = os.open(job['target_name'], O_FILE, dir_fd=dfd)
                            try:
                                same = sha_fd(checked, final.st_size) == job['digest']
                            finally:
                                os.close(checked)
                        if same:
                            self.set_state(job['id'], 'published', target_dev=final.st_dev, target_ino=final.st_ino)
                            # Once the exact linked inode and digest are confirmed,
                            # removing only the named staging link is safe.
                            os.unlink(self.stage_name(job), dir_fd=dfd)
                            fsync_dir(dfd)
                            state = 'published'
                        else:
                            self.set_state(job['id'], 'manual-review', error='Interrupted publication needs operator reconciliation')
                    finally:
                        os.close(dfd)
                if state == 'published':
                    dfd = _walk(self.root_fd, safe_parts(job['dest_dir'], directory=True))
                    try:
                        try:
                            fd = os.open(job['target_name'], O_FILE, dir_fd=dfd)
                            try:
                                published = os.fstat(fd)
                                valid = stat.S_ISREG(published.st_mode) and \
                                    published.st_size == job['src_size'] and \
                                    (published.st_dev, published.st_ino) == \
                                    (self.get(job['id'])['target_dev'], self.get(job['id'])['target_ino']) and \
                                    sha_fd(fd, published.st_size) == job['digest']
                            finally:
                                os.close(fd)
                        except (OSError, ValueError):
                            valid = False
                    finally:
                        os.close(dfd)
                    if valid and job['kind'] == 'copy':
                        self.set_state(job['id'], 'completed', error='Recovered verified published copy')
                    else:
                        # Moves remain ambiguous; a crash may occur between
                        # final publication and original unlink.
                        self.set_state(job['id'], 'manual-review', error='Interrupted move or modified publication: review manually')
                results.append(dict(id=job['id'], state=self.get(job['id'])['state']))
        return results

    def undo(self, job_id: str) -> dict:
        """Undo only if the published inode and SHA-256 are unchanged."""
        with self.worker_lock():
            job = self.get(job_id)
            if job['state'] != 'completed' or not job['target_name'] or not job['digest']:
                raise ValueError('Only completed verified transfers can be undone')
            dfd = _walk(self.root_fd, safe_parts(job['dest_dir'], directory=True))
            try:
                fd = os.open(job['target_name'], O_FILE, dir_fd=dfd)
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (job['target_dev'], job['target_ino']) or \
                            st.st_size != job['src_size'] or sha_fd(fd, st.st_size) != job['digest']:
                        raise ValueError('Published content changed; undo refused')
                    if job['kind'] == 'copy':
                        os.unlink(job['target_name'], dir_fd=dfd)
                        fsync_dir(dfd)
                    else:
                        with open_parent(self.root_fd, job['source']) as (sdir, sname):
                            # No-replace link is only available on the same filesystem.
                            os.link(job['target_name'], sname, src_dir_fd=dfd, dst_dir_fd=sdir,
                                    follow_symlinks=False)
                            fsync_dir(sdir)
                            os.unlink(job['target_name'], dir_fd=dfd)
                            fsync_dir(dfd)
                    self.set_state(job_id, 'undone')
                finally:
                    os.close(fd)
            finally:
                os.close(dfd)
            return dict(id=job_id, state='undone')


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root', required=True, type=Path, help='Exclusively controlled source/destination tree')
    p.add_argument('--db', required=True, type=Path, help='SQLite durable operation journal outside the source tree')
    sp = p.add_subparsers(dest='action', required=True)
    create = sp.add_parser('submit')
    create.add_argument('source', help='File path relative to root')
    create.add_argument('destination', help='Existing destination directory relative to root; use empty string for root')
    create.add_argument('--kind', choices=['copy', 'move'], default='copy')
    create.add_argument('--collision', choices=['fail', 'skip', 'keep-both'], default='fail')
    run = sp.add_parser('run'); run.add_argument('job_id')
    for action in ('pause','resume','cancel','retry','undo','status'):
        x = sp.add_parser(action); x.add_argument('job_id')
    sp.add_parser('recover')
    sp.add_parser('list')
    a = p.parse_args()
    service = None
    try:
        service = TransferService(a.root, a.db)
        if a.action == 'submit':
            result = {'job_id': service.submit(a.source, a.destination, a.kind, a.collision)}
        elif a.action == 'run': result = service.run(a.job_id)
        elif a.action in ('pause','resume','cancel','retry'):
            service.control(a.job_id, a.action)
            result = dict(service.get(a.job_id))
        elif a.action == 'status': result = dict(service.get(a.job_id))
        elif a.action == 'undo': result = service.undo(a.job_id)
        elif a.action == 'recover': result = service.recover()
        else: result = [dict(x) for x in service.db.execute('SELECT * FROM jobs ORDER BY created,id')]
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0
    except Exception as error:
        print(f'ERROR: {error}', file=sys.stderr)
        return 1
    finally:
        if service is not None: service.close()


if __name__ == '__main__':
    raise SystemExit(main())
