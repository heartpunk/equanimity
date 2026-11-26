"""Private subprocess binding to elfutils' libdebuginfod."""
import ctypes
import errno
import os
import re
import tempfile
import sys


class ConfirmedMiss(Exception):
    pass


def _lookup_error(code: int, trace: bytes, server_count: int) -> Exception:
    if code != errno.ENOENT:
        return OSError(code, os.strerror(code))
    # elfutils maps many HTTP and curl failures to ENOENT. Its verbose fd
    # includes libcurl's per-URL error; never emit request headers or URLs.
    misses: set[int] = set()
    statuses: set[int] = set()
    for index, detail in re.findall(rb"^url (\d+) ([^\n]+)", trace, re.MULTILINE):
        response = re.fullmatch(rb"The requested URL returned error: (\d{3})", detail.strip())
        if response is None:
            continue
        status = int(response[1])
        if status not in (404, 410):
            return RuntimeError(f"HTTP {status}")
        misses.add(int(index))
        statuses.add(status)
    if server_count and misses == set(range(server_count)):
        return ConfirmedMiss("HTTP " + "/".join(str(s) for s in sorted(statuses)))
    return RuntimeError("no artifact available; no confirmed HTTP miss (possibly cached)")


def lookup(identity: str) -> bytes:
    lib = ctypes.CDLL(os.environ.get("EQUANIMITY_LIBDEBUGINFOD", "libdebuginfod.so.1"))
    ptr = ctypes.c_void_p
    lib.debuginfod_begin.argtypes = []
    lib.debuginfod_begin.restype = ptr
    lib.debuginfod_set_verbose_fd.argtypes = [ptr, ctypes.c_int]
    lib.debuginfod_set_verbose_fd.restype = None
    lib.debuginfod_end.argtypes = [ptr]
    lib.debuginfod_end.restype = None
    lib.debuginfod_find_debuginfo.argtypes = [
        ptr, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ptr),
    ]
    lib.debuginfod_find_debuginfo.restype = ctypes.c_int
    libc = ctypes.CDLL(None)
    libc.free.argtypes = [ptr]
    libc.free.restype = None
    with tempfile.TemporaryFile() as trace:
        client = lib.debuginfod_begin()
        if not client:
            raise RuntimeError("debuginfod_begin failed")
        path = ptr()
        try:
            lib.debuginfod_set_verbose_fd(client, trace.fileno())
            # A zero length selects the ABI's NUL-terminated hexadecimal form.
            fd = lib.debuginfod_find_debuginfo(client, identity.encode("ascii"), 0, ctypes.byref(path))
            if fd < 0:
                trace.seek(0)
                raise _lookup_error(-fd, trace.read(), len(os.environ["DEBUGINFOD_URLS"].split()))
            try:
                if not path.value:
                    raise RuntimeError("libdebuginfod returned an empty cache path")
                return ctypes.string_at(path)
            finally:
                os.close(fd)
        finally:
            libc.free(path)
            lib.debuginfod_end(client)


if __name__ == "__main__":
    try:
        sys.stdout.buffer.write(lookup(sys.argv[1]))
    except ConfirmedMiss:
        sys.exit(2)
    except (OSError, RuntimeError) as error:
        print(error, file=sys.stderr)
        sys.exit(1)
