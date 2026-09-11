# muxy

SSH-like remote sessions for AI coding harnesses (`pi`, `codex`, `claude`).
One daemon per host, TLS-encrypted, password auth, backed by `tmux` so
sessions survive disconnects.

```sh
muxy create desktop pi-1 /root/projects/bot   # create + attach
muxy connect desktop pi-1                      # re-attach
muxy list desktop                              # list sessions
muxy delete desktop pi-1                       # kill session
```

Detach with `Ctrl-]` — the session keeps running on the host.

## Install

Requires Go 1.24+ to build, and `tmux` on every host.

```sh
go build -o muxy .
cp muxy /usr/local/bin/muxy        # sudo if needed
```

## Host setup

On each host (e.g. `desktop`):

```sh
sudo muxy setup                    # password, TLS cert, /etc/muxy/config.yaml
sudo muxy daemon                   # or deploy/muxy.service via systemd
```

`setup` prompts for a password (stored as bcrypt hash only), generates a
self-signed cert, and validates `tmux` + harness binaries. Harness
name → binary mappings live in `/etc/muxy/config.yaml`:

```yaml
harnesses:
  pi:     { binary: /root/.nvm/versions/node/v24.21.0/bin/pi }
  codex:  { binary: /usr/local/bin/codex }
```

## Client usage

```sh
muxy add-host desktop 192.168.1.50
muxy create desktop pi-1                        # harness inferred from pi-*
muxy create desktop pi-1 /root/projects/bot    # run in a host directory
muxy create desktop scratch --harness pi -- --model opus
muxy connect desktop pi-1
muxy list desktop
muxy delete desktop pi-1
```

- Password is prompted every time (never in argv/env/logs).
- First connect shows the server cert fingerprint — verify, accept once,
  it's pinned in `~/.config/muxy/known_hosts.yaml`.
- `muxy create --no-attach` creates in the background without attaching.

## Security

- TLS 1.3, self-signed cert, TOFU pinning (SSH-style). Fingerprint change
  aborts with a warning.
- Password sent inside TLS only, bcrypt-verified, rate-limited
  (5 fails → 30s lockout per IP).
- Session names validated; tmux invoked via argv (no shell).

## Layout

- `cmd/` — CLI (`setup`, `daemon`, `create`, `connect`, `list`, `delete`)
- `internal/daemon` — TLS server, auth, tmux bridging
- `internal/client` — dial, TOFU, raw-terminal attach
- `internal/proto` — frame protocol (JSON hello + PTY byte stream)
- `internal/tmux` — tmux argv wrapper
- `internal/auth` — bcrypt + lockout tracker
- `internal/tlscert` — self-signed cert generation
- `deploy/` — systemd unit + launchd plist

## Dev

```sh
go vet ./... && go test ./...
```
