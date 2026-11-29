# Belay v0.3.0-rc.3

Third release candidate. Fixes upgrades on Windows, which left the Belay
service stopped. Everything in [v0.3.0-rc.2](RELEASE_NOTES_v0.3.0-rc.2.md)
and [v0.3.0-rc.1](RELEASE_NOTES_v0.3.0-rc.1.md) still applies.

## Fixes

- **Upgrading no longer leaves the Belay service stopped.** Found while
  installing rc.2 over rc.1. Two problems together:
  - The installer stops the service before it replaces the files, and its
    last step (`belay install-service --enable`) only created the service.
    On an upgrade the service already exists, so that step failed and the
    service was never started again. It now updates the existing service to
    the new configuration and starts it; a service that already runs is not
    an error.
  - The desktop app, opened from the installer's last page, found no daemon
    and started its own. That daemon holds the named pipe the service needs
    (the pipe accepts a single owner, so nothing can impersonate the
    daemon), and every later start of the service failed with "Access is
    denied" until it exited. With the service installed, the app now waits
    up to 20 seconds for it and does not start a daemon of its own on
    Windows; if the service still does not answer, the app logs how to start
    it.

  Machines upgraded to rc.1 or rc.2 may have a stopped service and a daemon
  started by the desktop app. Installing rc.3 stops both and starts the
  service.

## Known limitations of this RC

- belay-1 is private. An installer built with it contains the model weights
  and is for testing on this machine only; it must not be published.
- After an upgrade, the service's Windows event-tracing detection stays off
  until the next reboot ("ETW detect disabled ... os error 183" in
  `%ProgramData%\Belay\logs\daemon.log`). The installer force-closes the old
  service, whose trace session outlives it. Rule checks, blocking and the
  router are unaffected.
- The desktop app's unit tests build only in release on Windows: in debug
  the scanner's YARA build step overflows its stack.
- Claude Code sessions started inside the Claude desktop app are not routed
  (see rc.2). Router autostart is Windows-only.
- The malware-scanner tests were skipped on the test machine because its
  real-time antivirus removes the EICAR samples.
- belay-1 rc1's model gaps are unchanged (see rc.1).

## Verification

On Windows 11, 2026-11-28 and 29, with the rc.2 Belay service installed and running:

- `cargo test --workspace --features router-model --no-fail-fast`:
  1735 passed, 0 failed, 4 ignored (87 test binaries). New test: an
  existing service is updated and a running one is not an error. At the
  default build parallelism the test build twice stopped on compiled
  libraries missing from `target\debug\deps` (a different set each time;
  each built fine alone), most likely the antivirus holding new files;
  with `-j 6` it built and ran.
- Desktop app (`desktop/src-tauri`, `cargo test --release --lib`): 30 passed.
- `cargo clippy` on the workspace and the desktop app with `-D warnings`:
  clean.
- The service fix checked live on the rc.2 install: with the service
  stopped, the fixed `install-service --enable` (as the installer runs it)
  started it again, and it took the pipe.
- The gate is unchanged since rc.1 (its replay and gate cases stand).
