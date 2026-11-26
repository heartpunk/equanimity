CFGFast accepts a separate ELF debug file. It checks the GNU build ID before
passing the file to CLE. The runtime ELF supplies all executable bytes.

The default is offline. Lookup checks an explicit `--debug-symbols PATH`
first and then the local `.build-id` store (`--debug-store`, default `/usr/lib/debug`).
An explicit missing file or a mismatched companion raises an error.
With remote lookup enabled, a miss, timeout or unavailable service emits
a diagnostic and CFGFast continues using the runtime's embedded symbols.

On Linux, the flake's `debuginfod` shell supplies libdebuginfod for the
optional client. Within that shell, for a Debian binary, run:

```sh
bazel run //:cfg -- --cfg-backend=cfgfast --debuginfod=debian /path/to/program
```

Choose the preset for the binary's origin: `debian`, `ubuntu`, `fedora`,
`arch`, or `nixpkgs` (the local service on port 1949). Bare `--debuginfod`
uses the first endpoint in `DEBUGINFOD_URLS`. An empty setting disables
remote lookup. Each lookup contacts one configured endpoint and has a
15-second deadline. The client uses the elfutils cache; `DEBUGINFOD_CACHE_PATH`
can select a different cache directory.

Python clients can pass `MapRequest(path, debuginfod=Debuginfod.DEBIAN)`.
