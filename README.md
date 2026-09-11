# muxy — encrypted remote AI-agent sessions over tmux

Single Go binary. Daemon per host over TLS 1.3 + password (bcrypt) + TOFU cert pinning.
Sessions are tmux sessions each running one AI harness (`pi`, `codex`, `claude`...).
Detach with `Ctrl-]` — the tmux session keeps running.

## Install

```sh
cd /Users/easonli/sideprojects/muxy
go build -o muxy .
sudo cp muxy /usr/local/bin/muxy
```

Requires `tmux` on every daemon host.

## Host setup (on `desktop`)

```sh
sudo muxy setup [--port 7222] [--tmux /usr/bin/tmux]
```

- Prompts for a password twice (min 8 chars), stores only a bcrypt hash.
- Generates a self-signed ECDSA cert (`/etc/muxy/cert.pem`) unless present.
- Writes `/etc/muxy/config.yaml` (0600). Edit `harnesses:` there — the map is
  **manual**: name → binary path + default args:

```yaml
harnesses:
  pi:     { binary: /usr/local/bin/pi }
  codex:  { binary: /opt/homebrew/bin/codex }
  claude: { binary: /usr/local/bin/claude, args: [--dangerously-skip-permissions] }
```

- Prints the cert SHA256 fingerprint for client pairing.

Run the server:

```sh
sudo muxy daemon        # or via systemd/launchd (see deploy/)
```

## Client usage (on your laptop)

```sh
muxy add-host desktop 192.168.1.50        # alias -> addr (port defaults 7222)

muxy create desktop pi-1 --harness pi     # create + attach (password prompt)
muxy create desktop pi-1                  # shorthand: prefix `pi` inferred
muxy create desktop scratch --harness pi -- --model opus   # extra harness args
muxy connect desktop pi-1                 # re-attach (errors if missing)
muxy list desktop                         # SESSION HARNESS ATTACHED CREATED
muxy delete desktop pi-1                  # confirm; -f to skip
```

- Password is prompted every time (no echo, never in argv/env/logs).
- First connect shows the server fingerprint — verify against `muxy setup`
  output, answer `y` to pin it in `~/.config/muxy/known_hosts.yaml`.
- A fingerprint change later aborts with MITM warning.
- `Ctrl-]` detaches, session keeps running. Window resizes are forwarded.

## Config locations

- Server: `/etc/muxy/config.yaml` (+ `cert.pem`, `key.pem`), 0600.
- Client: `~/.config/muxy/config.yaml` (aliases), `known_hosts.yaml` (pins).
- Flags: `--config` (server path), `--client-config`, `--port` on setup.

## Security model

- TLS 1.3, self-signed ECDSA P-256, TOFU pin (SSH-style).
- Password inside TLS only, bcrypt-verified, rate-limited (5 fails → 30s lockout/IP).
- Session names validated; tmux invoked via argv (no shell).

## Deploy

- `deploy/muxy.service` — systemd unit (Linux).
- `deploy/com.muxy.daemon.plist` — launchd (macOS).
- Daemon restarts are safe: tmux sessions survive, `connect` re-attaches.

## Dev

```sh
go build ./... && go vet ./... && go test ./...
```
