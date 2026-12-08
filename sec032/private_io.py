"""Stage 2: one private-file reader for the verifier and recovery gates.
POSIX (production/recovery): O_NOFOLLOW|O_NONBLOCK, regular file, mode must deny group/other (0600), stable size/mtime/ctime.
Windows: POSIX modes/O_NOFOLLOW do not exist. Allowed ONLY when TL_WINDOWS_LOCAL_TEST=1 (synthetic local tests);
reparse points (symlinks/junctions) are refused and the opened handle must be the same file as the checked path.
ACL privacy is NOT enforced on Windows; real KEK recovery must run on POSIX with umask 077.
"""
import os, stat

WINDOWS_FLAG = 'TL_WINDOWS_LOCAL_TEST'

def platform_mode():
    return 'posix-0600' if os.name == 'posix' else 'windows-local-test-no-acl-check'

def read_private(path, limit):
    """Return (bytes, (st_dev, st_ino)). Raises ValueError on any unsafe or unstable input."""
    if os.name == 'posix':
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    else:
        if os.environ.get(WINDOWS_FLAG) != '1':
            raise ValueError('private-file checks need POSIX; set %s=1 only for synthetic local tests' % WINDOWS_FLAG)
        before = os.lstat(path)
        if stat.S_ISLNK(before.st_mode) or getattr(before, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError('unsafe file')
        fd = os.open(path, os.O_RDONLY | getattr(os, 'O_BINARY', 0))
        opened = os.fstat(fd)
        if (opened.st_dev, opened.st_ino) != (before.st_dev, before.st_ino):
            os.close(fd); raise ValueError('file changed')
    with os.fdopen(fd, 'rb') as f:
        a = os.fstat(f.fileno())
        if not stat.S_ISREG(a.st_mode) or (os.name == 'posix' and a.st_mode & 0o077) or not 0 < a.st_size <= limit:
            raise ValueError('unsafe file')
        raw = f.read(limit + 1); b = os.fstat(f.fileno())
        if len(raw) != a.st_size or (a.st_size, a.st_mtime_ns, a.st_ctime_ns) != (b.st_size, b.st_mtime_ns, b.st_ctime_ns):
            raise ValueError('file changed')
        return raw, (a.st_dev, a.st_ino)
