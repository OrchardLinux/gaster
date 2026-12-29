# Orchard Gaster worker

This builds the executable Orchard runs as a subprocess. It is separate from
the upstream `gaster` CLI; the root Makefile and its targets are unchanged.

From the repository root, run:

```sh
make -C orchard-worker
make -C orchard-worker check
```

An entry (`pwn`) writes upstream's diagnostics, each stage as it is tried
and whether it worked, to stderr for the caller's log. A key operation
(`unwrap`) writes none, so that no key reaches a log. Its exit status names
the step that failed: 10, the device could not be opened; 11, it has no
gaster mark or is another chip; 12, it did not take the command; 13, no
whole answer came; 14, the answer is not the payload's; 15, the AES engine
reported an error; 16, the keys could not be handed to the caller.

The setup stage is a race: a transfer has to be aborted after only part of
its data went out. The worker reports how it went (`SETUP won after N
attempts: before the abort A to B bytes went out, under the limit of L in K
attempts`), every 500 attempts while it is still trying. Upstream tries for
ever; the worker ends with exit status 3 once the device takes no request
any more, which is a device that has left DFU mode.

On A7 the boot ROM runs the patch at the USB reset after it. Where the
device comes back without gaster's mark, upstream starts all four stages
over on the heap the first round left, which crashed A7 boot ROMs at SPRAY
every time it was seen. The worker resets the device again instead, up to
three times, then ends with exit status 4 and the device in DFU mode; only
a new DFU entry starts over. Each SETUP stage reports its own attempts.

For a test run, three environment variables set the timing in ms (decimal):
`ORCHARD_GASTER_USB_TIMEOUT` (a request's timeout, 5), and
`ORCHARD_GASTER_ABORT_MIN` and `ORCHARD_GASTER_ABORT_MAX` (the least and
the most an attempt waits before its abort; 0 and the request timeout).
Without them the timing is upstream's. `ORCHARD_GASTER_ABORT_RAISE=1` makes
the most a start and not a limit: where no attempt in 500 got a byte out
before its abort, the most goes up by a millisecond (`SETUP: no byte went
out before the abort in the last 500 attempts; waiting up to N ms before it
now`), as far as the request timeout. A wait that is too short for a
computer's USB can never win; one that gets bytes out is left alone.

The executable is `orchard-worker/target/worker/gaster-worker`. The `check`
target runs the worker's self-test without accessing USB. Builds require Cargo
and a C compiler. Linux also requires `pkg-config` and libusb development files;
the Linux executable needs libusb at runtime. The macOS build uses the system
CoreFoundation and IOKit frameworks.

`worker.c` and `generate.rs` came from Orchard's `crates/device` at revision
`5998317`. The generator verifies the source and payloads against the original
pins from `HoolockLinux/gaster@2b9d747f2367f8c0860def02ec4fd299e531c52a` and
writes generated files under `target/worker/`. Review any change to the upstream
revision and its pins together. Keep the worker's command-line and reply
contract compatible with Orchard's Rust caller when producing a release.

Upstream Gaster is Apache-2.0 (see `../LICENSE`). The Orchard files retain
the GPL-2.0-or-later license declared in their source workspace. Releases of
the combined worker use GPL-3.0 (see `COPYING`).

## Release a worker

The **Orchard Gaster worker** Actions workflow builds and self-tests native
binaries for macOS and Linux on `aarch64` and `x86_64`. Run it manually on the
branch for a build-only check. Once that revision is on the remote, push a new
version tag, for example:

```sh
git tag -a orchard-worker-v0.1.7 -m 'Orchard Gaster worker v0.1.7'
git push origin orchard-worker-v0.1.7
```

The tag run creates a draft GitHub release with four raw executables,
`SHA256SUMS`, and both license notices. Review and publish the draft; the release
notes list the exact sizes and hashes Orchard pins. Use a new tag for any
change to an already published binary. Before deleting Orchard's bundled
worker, verify a cold download and a cached offline run using the published
assets.
