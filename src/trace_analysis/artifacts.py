"""Portable, deterministic access to existing static artifacts.

Descriptor-relative traversal/read handles paths longer than macOS PATH_MAX.
Unreadable artifacts are recorded, never silently converted into evidence absence.
No sample contents are executed and no input files are written.
"""
from __future__ import annotations
import contextlib, contextvars, errno, io, os, stat
from pathlib import Path

_session = contextvars.ContextVar('trace_artifact_session', default=None)


@contextlib.contextmanager
def artifact_session():
    state = {'catalogs': {}, 'errors': {}}
    token = _session.set(state)
    try:
        yield state
    finally:
        _session.reset(token)


def record_error(path, exc):
    state = _session.get()
    if state is not None:
        key = (str(path), getattr(exc, 'errno', None), str(exc))
        state['errors'][key] = {'relative_path': str(path), 'errno': getattr(exc, 'errno', None), 'error': str(exc)}


@contextlib.contextmanager
def _parent_fd(path):
    parts = Path(os.path.abspath(path)).parts
    fd = os.open(parts[0], os.O_RDONLY)
    try:
        for part in parts[1:-1]:
            nxt = os.open(part, os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0), dir_fd=fd)
            os.close(fd)
            fd = nxt
        yield fd, parts[-1]
    finally:
        os.close(fd)


class ArtifactPath(type(Path())):
    """Path-compatible input view, also used by the preserved legacy analyzers."""

    def stat(self, *, follow_symlinks=True):
        cached=getattr(self,'_trace_stat',None)
        if cached is not None and follow_symlinks:return cached
        try:
            return super().stat(follow_symlinks=follow_symlinks)
        except OSError as exc:
            if exc.errno != errno.ENAMETOOLONG or os.name != 'posix':
                if exc.errno not in {errno.ENOENT, errno.ENOTDIR}:
                    record_error(self, exc)
                raise
            try:
                with _parent_fd(self) as (fd, name):
                    return os.stat(name, dir_fd=fd, follow_symlinks=follow_symlinks)
            except OSError as retry:
                record_error(self, retry)
                raise

    def open(self, mode='r', buffering=-1, encoding=None, errors=None, newline=None):
        try:
            return super().open(mode, buffering, encoding, errors, newline)
        except OSError as exc:
            if exc.errno != errno.ENAMETOOLONG or os.name != 'posix' or any(c in mode for c in 'wax+'):
                record_error(self, exc)
                raise
            try:
                with _parent_fd(self) as (fd, name):
                    handle = os.open(name, os.O_RDONLY, dir_fd=fd)
                return io.open(handle, mode, buffering, encoding, errors, newline, closefd=True)
            except OSError as retry:
                record_error(self, retry)
                raise

    def _catalog(self):
        key=str(self);state=_session.get()
        if state is not None and key in state['catalogs']:return state['catalogs'][key]
        entries=[]
        def on_error(exc):record_error(getattr(exc,'filename',key) or key,exc)
        anchors={}
        def directory_fd(path):
            text=str(path)
            ancestors=[k for k in anchors if text==k or text.startswith(k+os.sep)]
            if ancestors:
                anchor=max(ancestors,key=len);fd=os.dup(anchors[anchor])
                remaining=text[len(anchor):].lstrip(os.sep)
                try:
                    for part in remaining.split(os.sep) if remaining else ():
                        nxt=os.open(part,os.O_RDONLY|getattr(os,'O_DIRECTORY',0),dir_fd=fd)
                        os.close(fd);fd=nxt
                    return fd
                except BaseException:
                    os.close(fd);raise
            try:return os.open(path,os.O_RDONLY|getattr(os,'O_DIRECTORY',0))
            except OSError as exc:
                if exc.errno!=errno.ENAMETOOLONG:raise
                with _parent_fd(path) as (parent,name):
                    return os.open(name,os.O_RDONLY|getattr(os,'O_DIRECTORY',0),dir_fd=parent)
        try:
            if os.name=='posix':
                # Iterative traversal, bounded anchor descriptors. A deep tree
                # takes linear opens instead of reopening every ancestor for
                # every directory, and neither recursion nor PATH_MAX is used.
                anchors[key]=directory_fd(self);pending=[self]
                while pending:
                    current=pending.pop();fd=None
                    try:
                        fd=directory_fd(current)
                        depth=len(current.parts)-len(self.parts)
                        if depth and depth%32==0:
                            anchors[str(current)]=os.dup(fd)
                            if len(anchors)>24:
                                oldest=next(k for k in anchors if k!=key)
                                os.close(anchors.pop(oldest))
                        with os.scandir(fd) as scan:children=sorted(scan,key=lambda e:e.name)
                        for entry in children:
                            p=ArtifactPath(current)/entry.name
                            try:p._trace_stat=entry.stat(follow_symlinks=True)
                            except OSError as exc:record_error(p,exc);continue
                            entries.append(p)
                            if entry.is_dir(follow_symlinks=False):pending.append(p)
                    except OSError as exc:record_error(current,exc)
                    finally:
                        if fd is not None:os.close(fd)
            else:
                for current,dirs,files in os.walk(self,onerror=on_error,followlinks=False):
                    for name in sorted(dirs+files):entries.append(ArtifactPath(current)/name)
        except OSError as exc:on_error(exc)
        finally:
            for fd in anchors.values():os.close(fd)
        entries.sort(key=str)
        if state is not None:state['catalogs'][key]=entries
        return entries

    def rglob(self, pattern):
        pattern = str(pattern)
        for p in self._catalog():
            rel = p.relative_to(self)
            if pattern == '*' or rel.match(pattern):
                yield p

    def glob(self, pattern):
        pattern = str(pattern)
        recursive = '**' in pattern
        for p in self._catalog():
            rel = p.relative_to(self)
            matched = rel.match(pattern) or (pattern.startswith('**/') and rel.match(pattern[3:]))
            if matched and (recursive or len(rel.parts) == len(Path(pattern).parts)):
                yield p


def source_fields(row):
    rel = str(row.get('relative_path') or row.get('file') or '').replace('\\', '/')
    ext = Path(rel).suffix.lower()
    known = {'.so', '.java', '.kt', '.js', '.dex', '.xml', '.json', '.smali', '.dart'}
    typ = ext[1:] if ext in known else ('assets' if '/assets/' in '/' + rel else ('other_binary' if row.get('provenance') in {'native_so', 'binary', 'decompiled_binary'} else 'other'))
    row.update(relative_path=rel, file_type=typ, in_assets=int('/assets/' in '/' + rel),
               offset_unit='byte' if row.get('provenance') in {'native_so', 'binary', 'decompiled_binary'} else 'unicode_character')
    return row
