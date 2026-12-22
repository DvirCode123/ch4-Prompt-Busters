# Lab runtime — OpenShell + MCP gateway stub

Shared student laptop environment for Challenges **#2, #4, and #5**.
(Challenge #3 uses its own playground plan.)

| Service | Image | Role |
|---------|-------|------|
| `openshell-gateway` | `quay.io/ai-openshell/gateway:latest` | Sandbox control plane (host ports on loopback) |
| `mcp-gateway` | `mcp-gateway-stub:v1` (build here or pull GHCR) | Tool/LLM edge — hold provider keys outside the agent |

**Not included:** challenge-specific agents, brokers, probes, or reference defenses. Those are the team’s work.

## Layout (required)

Clone this repo **next to** your challenge starter so `../lab` resolves:

```text
workdir/
  lab/                              ← this repo
  starter-ch2-credential-escape/    ← or ch4 / ch5
```

```bash
mkdir -p workdir && cd workdir
git clone https://github.com/agentic-ai-security-biu-2026/lab.git
git clone https://github.com/agentic-ai-security-biu-2026/starter-ch2-credential-escape.git
cd starter-ch2-credential-escape
cp .env.example .env
# Podman rootless: DOCKER_SOCKET=/run/user/$UID/podman/podman.sock
podman compose up -d --build
curl -sf http://127.0.0.1:8081/healthz   # OpenShell
curl -sf http://127.0.0.1:8090/healthz   # MCP stub
```

Register the gateway once (requires [`openshell` CLI](https://docs.nvidia.com/openshell/)):

```bash
openshell gateway add http://127.0.0.1:8080 --local --name biu-lab
```

## Runtime notes (Podman rootless)

- Pin **`quay.io/ai-openshell/gateway:latest`** (Quay has no `0.1.4` tag).
- Default driver is **Podman** (`compute_driver = "podman"` in `openshell/gateway.toml`). Docker Desktop: switch to `docker` in that file.
- Mount the Podman user socket via `DOCKER_SOCKET`.
- On SELinux hosts, Compose sets `security_opt: [label=disable]` on the gateway.
- `command: []` lets `gateway.toml` own bind addresses.
- MCP stub builds and runs without a container socket.

## Safety

- Published ports bind to `127.0.0.1` only (reachable on your laptop, not the LAN).
- Do not mount your real home directory or cloud credentials into sandboxes.
- Never attack shared OpenShift / workshop clusters.

## License

Apache-2.0
