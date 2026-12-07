# Repository instructions

Binding on every change and every review. Terse on purpose. "Operator" is the human you work for.

`proxy-tunnels` is the tunnel engine Scryer and Weaver embed: SSH forwarding, userspace WireGuard, optional HTTP/3 CONNECT, and the loopback SOCKS5 front that makes a tunnel look like an ordinary proxy. It is built for those two applications only (`README.md`).

## Commands

- Always pass `--locked` to Cargo commands.
- Before a commit is proposed, all four pass:
  - `cargo fmt --all -- --check`
  - `cargo clippy --locked --all-targets --all-features -- -D warnings`
  - `cargo nextest run --locked --all-features --no-fail-fast`
  - `python3 -m unittest discover -s tests -p 'test_*.py'`
- CI runs CodeQL only, on a schedule. Nothing runs the tests on a pull request, so the local run is the gate. Say which commands passed.

## Release

- **The version bump goes in the first pull request.** A pull request whose change is meant to ship carries the `build: version X.Y.Z` commit as its last commit: `Cargo.toml` and the `proxy-tunnels` entry in `Cargo.lock`. Never open a second pull request for the bump alone.
- Check before opening a pull request: does the branch change anything a consumer will pin (code, a feature, a dependency)? If yes, the version already differs from the last tag.
- A documentation-only or CI-only change carries no bump. Say so in the pull request.
- The bump is what Rust semver requires. Below 1.0, added API or a fix bumps the patch number; a breaking change bumps the minor number.
- A dependency re-pin that is part of the change (a new fork tag, for example) goes in the same pull request.
- After the merge the only step left is the tag: `vX.Y.Z`, signed and annotated, on `main` after the merge. A tag is immutable; never move one.
- Tags, pushes and pull requests need the operator's instruction. Preparing the commits does not.
- The crate is not published (`publish = false`). Consumers pin a signed tag and commit their `Cargo.lock`.

## Consumers

- Scryer and Weaver are the only consumers. Before changing a public type, function, feature or default, read how both call it.
- A default never changes under a consumer. New behaviour is opt-in, as `with_download_tuning()` is: Scryer's constructors and spec literals keep working unchanged.
- `test-support` is for tests and examples. It is never on in a product build, and a consumer enables it only in development dependencies.
- The embedding application owns configuration, secrets, host-key pins, authorization and health reporting, through `TunnelObserver`. This crate never persists anything and never decides policy.

## Routing and names

- Only the embedding application decides who resolves a name. Tunnel endpoint names go to the resolver it injects; a WireGuard tunnel's `resolve_host` uses its configured tunnel DNS only. `clippy.toml` forbids `tokio::net::lookup_host` and `ToSocketAddrs::to_socket_addrs`.
- A new `#[expect(clippy::disallowed_methods)]` or a change to `clippy.toml` needs the operator's approval. Never widen a guard to pass a change.
- No fallback to the host's own route. A tunnel that is down fails its dials; it never sends the traffic another way.
- The SOCKS5 front is loopback-only, CONNECT-only and authenticated. It gains no command, no address family and no unauthenticated path.
- WireGuard never touches an OS interface: no TUN device, no routing-table entry, no elevated privilege.
- When an outer tunnel stops, a tunnel carried inside it stops too: open streams end and new dials fail instead of waiting.

## Connections and sessions

A session is shared by many connections. One bad destination, one slow reader or one lost connection must not take the others down, and must not leave a dead session in use.

- A session whose connection has ended is replaced before it is handed out. A dial never receives a session known to be gone.
- A destination that does not answer fails that dial, in bounded time, and keeps the session.
- A reader that stops reading holds back its own stream only.
- An HTTP/3 dial that meets a session past GOAWAY sends its request on a new session.
- Every wait on a remote peer is bounded. Every queue, buffer and admission count is bounded, and the bound is a named constant.
- `shutdown()` stops the owned session and refuses further dials.

## WireGuard stack

- The socket limit is a hard cap in the stack (`MAX_MAX_SOCKETS`), counting connections still closing. Memory at the cap is stated wherever a buffer size changes.
- The MTU is fixed when a tunnel comes up. No run-time MTU change and no path discovery. A carried tunnel's MTU comes from `carried_mtu` and nowhere else.
- The immediate-ACK threshold stays at smoltcp's default. `tests/smoltcp_ack_threshold.rs` reads that off the wire.
- A throughput or memory claim comes with a measurement. An optimisation keeps the packets a peer sees unless the operator approved a difference.

## Dependencies

- One crypto backend: `aws-lc-rs`. `ring` never enters the tree. A dependency's default features stay off where they would add one.
- `russh` and `smoltcp` come from Scryer's forks, pinned by signed tag. A change to either is made in the fork, tagged there, then re-pinned here. Never pin a branch or a bare revision.
- `vendor/h3` and `vendor/h3-quinn` carry exactly the modifications listed in `vendor/README.md`. Another modification updates that list in the same change.
- The comments in `Cargo.toml` say why each dependency and feature is there. A change to one updates its comment.
- A new dependency needs the operator's approval.

## Secrets

- Key material, passwords and proxy credentials appear in no log, error, debug output or event.
- `.githooks/pre-commit` rejects local usernames, home-directory paths and secrets. Keep it enabled: `git config core.hooksPath .githooks`. A new test key gets no blanket exemption.
- Vulnerability detail follows `SECURITY.md`. It does not go in a public pull request.

## Test determinism

Same result on a slow, loaded, shared runner as on an idle workstation.

- Wait for the condition asserted (a signal, a record, a state). Never for elapsed time. No fixed sleeps, no polling loops.
- Control time: paused clock, manual clock, injected intervals.
- A test fixture signals its changes, and the test waits on that signal.
- Assert what the peer received or recorded, not a side effect that also has other causes.
- Tests use the in-process doubles (`test_support`, the WireGuard test peer, the HTTP/3 fixture) and loopback only. No test reaches a real server.
- Never fix a flake with a longer timeout, a sleep or a retry. Remove the race.

## Repository hygiene

- Commits and tags are signed. Never pass `--no-gpg-sign`.
- Never run destructive git working-tree operations (`checkout --`, `restore`, `reset --hard`, `clean`, `stash`) in a shared checkout.
- Branch names use gitflow prefixes: `feature/…`, `bugfix/…`, `hotfix/…`; a release branch is `release-X.Y.Z`.
- No `.md` file is created, changed, renamed or deleted without the operator's approval.
- Workflow actions are GitHub-owned and pinned to full commit SHAs.
