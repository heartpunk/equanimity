"""Private subprocess binding to elfutils' libdebuginfod."""
import ctypes
import errno
import os
import sys


def lookup(identity: str) -> bytes:
    lib = ctypes.CDLL(os.environ.get("EQUANIMITY_LIBDEBUGINFOD", "libdebuginfod.so.1"))
    ptr = ctypes.c_void_p
    lib.debuginfod_begin.argtypes = []
    lib.debuginfod_begin.restype = ptr
    lib.debuginfod_end.argtypes = [ptr]
    lib.debuginfod_end.restype = None
    lib.debuginfod_find_debuginfo.argtypes = [
        ptr, ctypes.c_char_p, ctypes.c_int, ctypes.POINTER(ptr),
    ]
    lib.debuginfod_find_debuginfo.restype = ctypes.c_int
    libc = ctypes.CDLL(None)
    libc.free.argtypes = [ptr]
    libc.free.restype = None
    client = lib.debuginfod_begin()
    if not client:
        raise RuntimeError("debuginfod_begin failed")
    path = ptr()
    try:
        # A zero length selects the ABI's NUL-terminated hexadecimal form.
        fd = lib.debuginfod_find_debuginfo(client, identity.encode("ascii"), 0, ctypes.byref(path))
        if fd < 0:
            raise OSError(-fd, os.strerror(-fd))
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
    except (OSError, RuntimeError) as error:
        print(error, file=sys.stderr)
        sys.exit(2 if isinstance(error, OSError) and error.errno == errno.ENOENT else 1)
