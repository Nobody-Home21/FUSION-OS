#!/usr/bin/env python3
"""Durable offline whole-directory transfers with no-overwrite publication.

POSIX/Linux host reference engine, NOT the guest Explorer worker. A private
staging tree is populated file-by-file, SHA-256 checked and fsynced. The final
renameat2(RENAME_NOREPLACE) publishes the WHOLE directory in one namespace step.
After restart, publication is reconciled without guessing about user data.
Moves archive their source instead of irreversibly deleting it, making undo
possible with storage overhead. Requires an exclusively controlled offline tree.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import uuid

from defender_durable_transfers import O_DIR, O_FILE, _walk, open_parent, safe_parts, fsync_dir

PART = '.defender-part-'
CHUNK = 256 * 1024
MAX_FILES = 100000
MAX_DEPTH = 64
RENAME_NOREPLACE = 1
_LIBC = ctypes.CDLL(None, use_errno=True)
if not hasattr(_LIBC, 'renameat2'):
    _RENAME = None
else:
    _RENAME = _LIBC.renameat2
    _RENAME.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    _RENAME.restype = ctypes.c_int


def no_replace(source_fd: int, src: str, dest_fd: int, dst: str) -> None:
    if _RENAME is None:
        raise OSError('Linux renameat2(RENAME_NOREPLACE) required for safe atomic publish')
    if _RENAME(source_fd, os.fsencode(src), dest_fd, os.fsencode(dst), RENAME_NOREPLACE):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), dst)


def hash_open(fd: int) -> str:
    h = hashlib.sha256()
    offset = 0
    while True:
        block = os.pread(fd, CHUNK, offset)
        if not block:
            return h.hexdigest()
        h.update(block)
        offset += len(block)


def read_inventory(root_fd: int, source: str) -> list[dict]:
    """Enumerate by openat/no-follow; reject links, devices, and oversized trees."""
    safe_parts(source)
    start = _walk(root_fd, safe_parts(source))
    stack = [(start, '', 0)]
    inventory = []
    try:
        while stack:
            fd, prefix, depth = stack.pop()
            try:
                for name in sorted(os.listdir(fd)):
                    if name in ('.', '..'):
                        continue
                    if '/' in name or '\x00' in name or '\\' in name or name.startswith(PART):
                        raise ValueError('Unrepresentable or reserved tree member')
                    relative = f'{prefix}/{name}' if prefix else name
                    safe_parts(relative)
                    st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                    if len(inventory) >= MAX_FILES:
                        raise ValueError('Directory entry limit exceeded')
                    if stat.S_ISDIR(st.st_mode):
                        if depth >= MAX_DEPTH:
                            raise ValueError('Directory depth limit exceeded')
                        child = os.open(name, O_DIR, dir_fd=fd)
                        stack.append((child, relative, depth+1))
                        inventory.append(dict(path=relative, kind='directory', size=0,
                                              dev=st.st_dev, inode=st.st_ino, mtime=0, sha=''))
                    elif stat.S_ISREG(st.st_mode) and st.st_nlink == 1:
                        reader = os.open(name, O_FILE, dir_fd=fd)
                        try:
                            now = os.fstat(reader)
                            if (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) != \
                               (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns):
                                raise ValueError('File changed during inventory')
                            digest = hash_open(reader)
                            after = os.fstat(reader)
                            if after.st_size != st.st_size or after.st_mtime_ns != st.st_mtime_ns:
                                raise ValueError('File changed during hashing')
                            inventory.append(dict(path=relative, kind='file', size=st.st_size,
                                                  dev=st.st_dev, inode=st.st_ino,
                                                  mtime=st.st_mtime_ns, sha=digest))
                        finally:
                            os.close(reader)
                    else:
                        raise ValueError('Symlinks, hardlinks, sockets and device nodes are forbidden')
            finally:
                os.close(fd)
        return sorted(inventory, key=lambda item: item['path'])
    except BaseException:
        for fd, _, _ in stack:
            os.close(fd)
        raise


@contextmanager
def directory_at(root: int, pieces: tuple[str, ...], create=False):
    fd = os.dup(root)
    try:
        for part in pieces:
            if create:
                try:
                    os.mkdir(part, 0o700, dir_fd=fd)
                    fsync_dir(fd)
                except FileExistsError:
                    pass
            child = os.open(part, O_DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


class TransferStopped(Exception):
    pass


class TreeTransactions:
    def __init__(self, root: Path, database: Path):
        if not sys.platform.startswith('linux') or _RENAME is None:
            raise RuntimeError('Linux renameat2 and openat required')
        if root.is_symlink() or not root.is_dir() or database.is_symlink() or \
           not database.parent.is_dir():
            raise ValueError('Unsafe working root or SQLite parent')
        self.root = root.resolve(strict=True)
        self.database = database.absolute()
        if self.database.is_relative_to(self.root):
            raise ValueError('Journal must reside outside the managed file tree')
        self.fd = os.open(self.root, O_DIR)
        self.db = sqlite3.connect(self.database, isolation_level=None, timeout=30)
        self.db.row_factory = sqlite3.Row
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.executescript('''
            CREATE TABLE IF NOT EXISTS transfers(
                id TEXT PRIMARY KEY, source TEXT NOT NULL, destination TEXT NOT NULL,
                kind TEXT NOT NULL, collision TEXT NOT NULL, target TEXT NOT NULL,
                stage TEXT NOT NULL, archive TEXT NOT NULL, state TEXT NOT NULL,
                total INTEGER NOT NULL, done INTEGER NOT NULL DEFAULT 0,
                error TEXT NOT NULL DEFAULT '',
                created TEXT DEFAULT CURRENT_TIMESTAMP);
            CREATE TABLE IF NOT EXISTS entries(
                batch TEXT NOT NULL REFERENCES transfers(id),
                path TEXT NOT NULL, kind TEXT NOT NULL, size INTEGER NOT NULL,
                dev INTEGER NOT NULL, inode INTEGER NOT NULL, mtime INTEGER NOT NULL,
                sha TEXT NOT NULL, copied INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(batch,path));
        ''')

    def close(self):
        self.db.close()
        os.close(self.fd)

    @contextmanager
    def lock(self):
        fd = os.open(str(self.database)+'.worker.lock',
                     os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            fcntl.flock(fd, fcntl.LOCK_UN)
            os.close(fd)

    def get(self, ident: str) -> sqlite3.Row:
        row = self.db.execute('SELECT * FROM transfers WHERE id=?', (ident,)).fetchone()
        if row is None:
            raise ValueError('Unknown transfer ID')
        return row

    def state(self, ident: str, state: str, reason=''):
        self.db.execute('UPDATE transfers SET state=?, error=? WHERE id=?',
                        (state, reason, ident))

    def items(self, ident: str) -> list[dict]:
        return [dict(r) for r in self.db.execute('SELECT * FROM entries WHERE batch=? ORDER BY path',(ident,))]

    def submit(self, source: str, destination: str, kind='copy', collision='fail') -> str:
        if kind not in ('copy', 'move') or collision not in ('fail','keep-both','skip'):
            raise ValueError('Invalid transfer policy')
        safe_parts(source); safe_parts(destination, directory=True)
        if destination == source or destination.startswith(source+'/'):
            raise ValueError('Destination cannot be inside the source directory')
        with directory_at(self.fd, safe_parts(destination, directory=True)):
            pass
        with self.lock():
            inventory = read_inventory(self.fd, source)
            ident = uuid.uuid4().hex
            target = safe_parts(source)[-1]
            if collision == 'keep-both':
                target = f'{target}-copy-{ident[:8]}'
            stage = '.defender-stage-'+ident
            archive = '.defender-archived-'+ident
            self.db.execute('BEGIN IMMEDIATE')
            try:
                self.db.execute('INSERT INTO transfers (id,source,destination,kind,collision,target,stage,archive,state,total) VALUES (?,?,?,?,?,?,?,?,?,?)',
                                (ident,source,destination,kind,collision,target,stage,archive,'queued',len(inventory)))
                self.db.executemany('INSERT INTO entries (batch,path,kind,size,dev,inode,mtime,sha) VALUES (?,?,?,?,?,?,?,?)',
                                    [(ident,v['path'],v['kind'],v['size'],v['dev'],v['inode'],v['mtime'],v['sha']) for v in inventory])
                self.db.execute('COMMIT')
            except Exception:
                self.db.execute('ROLLBACK')
                raise
            return ident

    def _source_unchanged(self, job: sqlite3.Row):
        current = read_inventory(self.fd,job['source'])
        expected = self.items(job['id'])
        if len(current) != len(expected):
            raise ValueError('Source directory membership changed since submission')
        for a, b in zip(current,expected):
            if any(a[key] != b[key] for key in ('path','kind','size','dev','inode','mtime','sha')):
                raise ValueError('Source directory member changed since submission: '+a['path'])

    def _stage_tree(self, job: sqlite3.Row):
        with directory_at(self.fd, safe_parts(job['destination'], directory=True)) as dst:
            try:
                os.mkdir(job['stage'],0o700,dir_fd=dst)
                fsync_dir(dst)
            except FileExistsError:
                pass
            with directory_at(dst, (job['stage'],)) as stage_fd:
                entries = self.items(job['id'])
                for item in entries:
                    if item['kind'] == 'directory':
                        with directory_at(stage_fd, safe_parts(item['path']), create=True):
                            pass
                for item in entries:
                    if item['kind'] != 'file':
                        continue
                    control = self.get(job['id'])['state']
                    if control == 'paused':
                        raise TransferStopped('paused')
                    if control == 'canceled':
                        raise TransferStopped('canceled')
                    self._copy_file(job,item,stage_fd)
                control = self.get(job['id'])['state']
                if control in ('paused','canceled'):
                    raise TransferStopped(control)

    def _copy_file(self, job: sqlite3.Row, item: dict, stage_fd: int):
        pieces = safe_parts(item['path'])
        with directory_at(stage_fd,pieces[:-1]) as dst, \
             directory_at(self.fd,safe_parts(job['source'])+pieces[:-1]) as srcdir:
            name=pieces[-1]
            src=os.open(name,O_FILE,dir_fd=srcdir)
            try:
                st=os.fstat(src)
                if not stat.S_ISREG(st.st_mode) or (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns)!=(
                    item['dev'],item['inode'],item['size'],item['mtime']):
                    raise ValueError('Source changed during staging')
                if item['copied']:
                    final=os.open(name,O_FILE,dir_fd=dst)
                    try:
                        if os.fstat(final).st_size!=item['size'] or hash_open(final)!=item['sha']:
                            raise ValueError('Previously staged file was modified')
                    finally:
                        os.close(final)
                    return
                partial=PART+name
                out=os.open(partial,os.O_RDWR|os.O_CREAT|os.O_NOFOLLOW|os.O_CLOEXEC,0o600,dir_fd=dst)
                try:
                    pst=os.fstat(out)
                    if not stat.S_ISREG(pst.st_mode) or pst.st_nlink!=1 or pst.st_size>item['size']:
                        raise ValueError('Unsafe interrupted staging file')
                    position=pst.st_size
                    if position:
                        existing=hashlib.sha256();original=hashlib.sha256()
                        offset=0
                        while offset<position:
                            count=min(CHUNK,position-offset)
                            existing.update(os.pread(out,count,offset));original.update(os.pread(src,count,offset))
                            offset+=count
                        if existing.digest()!=original.digest():
                            raise ValueError('Interrupted file prefix does not match source')
                    while position<item['size']:
                        block=os.pread(src,min(CHUNK,item['size']-position),position)
                        if not block:
                            raise ValueError('Unexpected source truncation')
                        written=os.pwrite(out,block,position)
                        if written!=len(block):
                            raise OSError('Short staging write')
                        position+=written
                    os.fsync(out)
                    if hash_open(out)!=item['sha']:
                        raise ValueError('Staged file SHA-256 mismatch')
                    now=os.fstat(src)
                    if now.st_size!=item['size'] or now.st_mtime_ns!=item['mtime'] or \
                       hash_open(src)!=item['sha']:
                        raise ValueError('Source changed during copy')
                    no_replace(dst,partial,dst,name)
                    fsync_dir(dst)
                    self.db.execute('UPDATE entries SET copied=1 WHERE batch=? AND path=?',
                                    (job['id'],item['path']))
                    self.db.execute('UPDATE transfers SET done=done+1 WHERE id=?',(job['id'],))
                finally:
                    os.close(out)
            finally:
                os.close(src)

    def _verify_tree(self, job: sqlite3.Row, name: str, destination=True) -> bool:
        prefix = job['destination'] if destination else job['source'].rsplit('/',1)[0] if '/' in job['source'] else ''
        source = '/'.join(p for p in (prefix,name) if p)
        try:
            actual=read_inventory(self.fd,source)
        except (OSError,ValueError):
            return False
        expected=self.items(job['id'])
        return len(actual)==len(expected) and all(a['path']==b['path'] and a['kind']==b['kind'] and
                     a['size']==b['size'] and a['sha']==b['sha'] for a,b in zip(actual,expected))

    def _publish(self, job: sqlite3.Row):
        with directory_at(self.fd,safe_parts(job['destination'],directory=True)) as dest:
            self.state(job['id'],'committing')
            try:
                no_replace(dest,job['stage'],dest,job['target'])
            except FileExistsError:
                if job['collision']=='skip':
                    self.state(job['id'],'skipped','Destination exists; staged tree retained for review')
                    return
                raise
            fsync_dir(dest)
            self.state(job['id'],'published')

    def _archive_source(self,job:sqlite3.Row):
        self._source_unchanged(job)
        with open_parent(self.fd,job['source']) as (parent,name):
            self.state(job['id'],'archiving')
            no_replace(parent,name,parent,job['archive'])
            fsync_dir(parent)
        self.state(job['id'],'completed')

    def run(self,ident:str) -> dict:
        with self.lock():
            try:
                job=self.get(ident)
                if job['state'] not in ('queued','running'):
                    raise ValueError('Transfer cannot be run in '+job['state'])
                self._source_unchanged(job)
                self.state(ident,'running')
                self._stage_tree(job)
                job=self.get(ident)
                if not self._verify_tree(job,job['stage']):
                    raise ValueError('Staged tree verification failed')
                self._source_unchanged(job)
                self._publish(job)
                job=self.get(ident)
                if job['state']=='published':
                    if job['kind']=='move': self._archive_source(job)
                    else: self.state(ident,'completed')
            except TransferStopped as control:
                # A pause/cancel takes effect only at file boundaries.
                # Keep already-fsynced staging files intact for explicit retry.
                self.state(ident,str(control),'Staging retained; no destination publication')
            except Exception as error:
                state=self.get(ident)['state']
                self.state(ident,'manual-review' if state in ('committing','published','archiving') else 'failed',str(error))
            return dict(self.get(ident))

    def control(self, ident: str, action: str) -> dict:
        if action not in ('pause','resume','cancel','retry'):
            raise ValueError('Unknown transfer control')
        row = self.get(ident)
        state = row['state']
        if action == 'pause' and state in ('queued','running'):
            self.state(ident,'paused')
        elif action == 'cancel' and state in ('queued','running','paused'):
            self.state(ident,'canceled','Staging retained for explicit inspection')
        elif action == 'resume' and state == 'paused':
            self.state(ident,'queued')
        elif action == 'retry' and state in ('failed','canceled'):
            self.state(ident,'queued','User explicitly retried; original manifest retained')
        else:
            raise ValueError('Control not allowed for '+state)
        return dict(self.get(ident))

    def recover(self)->list[dict]:
        results=[]
        with self.lock():
            for row in self.db.execute("SELECT id FROM transfers WHERE state IN ('running','committing','published','archiving','undoing')").fetchall():
                ident=row['id'];job=self.get(ident)
                try:
                    if job['state']=='running':
                        self.state(ident,'queued','Restarted after interrupted staging; verify prefix on next run')
                    elif job['state']=='undoing':
                        self.state(ident,'manual-review','Interrupted two-step undo: do not delete either directory')
                    elif job['state'] in ('committing','published','archiving'):
                        with directory_at(self.fd,safe_parts(job['destination'],directory=True)) as dest:
                            names=set(os.listdir(dest))
                        if job['target'] in names and job['stage'] not in names and \
                                self._verify_tree(job,job['target']):
                            if job['kind']=='copy':
                                self.state(ident,'completed','Verified directory publication after restart')
                            else:
                                with open_parent(self.fd,job['source']) as (parent,name):
                                    present=set(os.listdir(parent))
                                if job['archive'] in present and name not in present and \
                                        self._verify_tree(job,job['archive'],destination=False):
                                    self.state(ident,'completed','Verified archived source after restart')
                                elif name in present and job['archive'] not in present:
                                    # Never discard a surviving original by assuming a move committed.
                                    self.state(ident,'manual-review','Published copy exists; archive original manually')
                                else:
                                    self.state(ident,'manual-review','Ambiguous source/archive after crash')
                        elif job['stage'] in names and job['target'] not in names:
                            self.state(ident,'queued','Publication not observed; recheck and retry')
                        else:
                            self.state(ident,'manual-review','Ambiguous stage/final paths; no automatic deletion')
                except Exception as error:
                    self.state(ident,'manual-review',str(error))
                results.append(dict(self.get(ident)))
        return results

    def undo(self,ident:str)->dict:
        with self.lock():
            job=self.get(ident)
            if job['state']!='completed' or not self._verify_tree(job,job['target']):
                raise ValueError('Undo refused: incomplete or changed destination tree')
            with directory_at(self.fd,safe_parts(job['destination'],directory=True)) as dest:
                retained='.defender-undo-'+ident
                if job['kind']=='move':
                    with open_parent(self.fd,job['source']) as (pfd,name):
                        if name in os.listdir(pfd) or job['archive'] not in os.listdir(pfd) or \
                                not self._verify_tree(job,job['archive'],destination=False):
                            raise ValueError('Cannot restore archived original safely')
                        self.state(ident,'undoing','Two-directory undo in progress')
                        no_replace(pfd,job['archive'],pfd,name)
                        fsync_dir(pfd)
                else:
                    self.state(ident,'undoing','Retaining undo tree (not deleting)')
                no_replace(dest,job['target'],dest,retained)
                fsync_dir(dest)
                self.state(ident,'undone','Retained previous destination at '+retained)
            return dict(self.get(ident))


def main()->int:
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--root',type=Path,required=True)
    p.add_argument('--db',type=Path,required=True)
    sub=p.add_subparsers(dest='action',required=True)
    s=sub.add_parser('submit');s.add_argument('source');s.add_argument('destination')
    s.add_argument('--kind',choices=['copy','move'],default='copy')
    s.add_argument('--collision',choices=['fail','skip','keep-both'],default='fail')
    for name in ('run','status','undo'):
        cmd=sub.add_parser(name);cmd.add_argument('id')
    for name in ('pause','resume','cancel','retry'):
        cmd=sub.add_parser(name);cmd.add_argument('id')
    sub.add_parser('recover');sub.add_parser('list')
    args=p.parse_args()
    svc=None
    try:
        svc=TreeTransactions(args.root,args.db)
        if args.action=='submit':result={'id':svc.submit(args.source,args.destination,args.kind,args.collision)}
        elif args.action=='run':result=svc.run(args.id)
        elif args.action=='status':result=dict(svc.get(args.id))
        elif args.action=='undo':result=svc.undo(args.id)
        elif args.action in ('pause','resume','cancel','retry'):result=svc.control(args.id,args.action)
        elif args.action=='recover':result=svc.recover()
        else:result=[dict(row) for row in svc.db.execute('SELECT * FROM transfers ORDER BY created,id')]
        print(json.dumps(result,indent=2,sort_keys=True))
        return 0
    except Exception as error:
        print('ERROR:',error,file=sys.stderr)
        return 1
    finally:
        if svc:svc.close()


if __name__=='__main__':
    raise SystemExit(main())
