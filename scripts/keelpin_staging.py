"""Use regular, isolated native Node module layouts without resolver overrides."""

from contextlib import contextmanager
import errno
from pathlib import Path
import shutil
import sys
import tempfile
from threading import Lock


_FICLONE = 0x40049409
_NO_CLONE = {errno.ENOSYS, errno.ENOTTY, errno.EXDEV, errno.ENOTSUP, errno.EINVAL, errno.EPERM}


def _copy_file(src, dst):
    if sys.platform == "linux":
        import fcntl

        with open(src, "rb") as source, open(dst, "wb") as target:
            try:
                fcntl.ioctl(target, _FICLONE, source.fileno())
            except OSError as exc:
                if exc.errno not in _NO_CLONE:
                    raise
            else:
                shutil.copystat(src, dst)
                return dst
    return shutil.copy2(src, dst)


class NodeStage:
    def __init__(self, source, modules, scratch, tree_digest, *, sandboxed):
        self.source = source
        self.modules = modules
        self.scratch = scratch
        self.tree_digest = tree_digest
        self.sandboxed = sandboxed
        self.lock = Lock()
        self.tmp = None
        self.copies = 0

    def _prepare(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="node-stage-", dir=self.scratch)
        path = Path(self.tmp.name) / "consumer"
        shutil.copytree(self.source, path, copy_function=_copy_file)
        if self.sandboxed:
            (path / "node_modules").mkdir()
        else:
            shutil.copytree(self.modules, path / "node_modules", copy_function=_copy_file)
            self.copies += 1
        self.root = path
        self.expected = None if self.sandboxed else self.tree_digest(path)

    @contextmanager
    def lease(self):
        if self.sandboxed:
            with self.lock:
                if self.tmp is None:
                    self._prepare()
            yield self.root
            return
        # A local fixture can write as the same user. Never run two fixtures
        # concurrently against the same copy or retain a copy after a write.
        with self.lock:
            if self.tmp is None:
                self._prepare()
            elif self.tree_digest(self.root) != self.expected:
                self.close()
                raise ValueError("Node stage changed between invocations")
            try:
                yield self.root
            finally:
                try:
                    changed = self.tree_digest(self.root) != self.expected
                except (ValueError, OSError):
                    self.close()
                    raise
                if changed:
                    self.close()
                    raise ValueError("Node fixture modified its stage")

    def close(self):
        if self.tmp is not None:
            self.tmp.cleanup()
            self.tmp = None
