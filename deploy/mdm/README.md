# Enterprise MDM Deployment Templates

This directory provides ready-to-deploy templates for organizations rolling out
the Agent Mesh Gateway (`agentmesh-node`) across managed macOS, Linux, and
Windows developer workstations via MDM (Jamf, Kandji, Fleet, Intune, Ansible, or
Puppet).

## Architecture (Three Layers)

1. **OS-Level Gateway Daemon (`agentmesh-node`):** Installed via native packages
   (`.deb`, `.rpm`, Homebrew, or `install.ps1`) and run continuously as a user
   service (`launchd`, `systemd --user`, or Windows Task Scheduler) listening on
   `127.0.0.1:8080` and `agentmesh.sock` / `operator.sock`.
2. **Admin/Root-Owned Policy Ceiling (`managed-policy.yaml`):** Deployed to
   `/etc/agentmesh/managed-policy.yaml` (`root:root` / `root:wheel`, mode `0644`)
   on Linux/macOS, or `%ProgramData%\agentmesh\managed-policy.yaml` (owned by
   `BUILTIN\Administrators` or `NT AUTHORITY\SYSTEM`, with write ACLs granted
   only to Administrators/SYSTEM) on Windows.
   Enforces `locked_mode: mesh`, `forbid_static_local_api_keys: true`,
   `forbid_mesh_detach: true`, attested `mandatory_egress_floor` labels, and
   workspace routing rules. User configs cannot weaken this policy, and the
   desktop tray (`agentmesh-tray`), CLI (`agentmesh-node mode`), and local web
   dashboard (`/ui`) automatically reflect the lock.
3. **Managed Agent Wiring + Portable Agent Plugin:**
   - **Google Antigravity:** Deploy `antigravity-admin-settings.json` to the
     OS-managed Antigravity admin settings directory so Antigravity routes all
     LLM traffic to `http://127.0.0.1:8080` (`genai` wire protocol).
   - **Claude Code:** Deploy `claude-managed-settings.json` to the OS-managed
     Claude Code settings directory (`/Library/Application Support/ClaudeCode/managed-settings.json`
     on macOS, `/etc/claude-code/managed-settings.json` on Linux,
     `C:\Program Files\ClaudeCode\managed-settings.json` on Windows).
   - **Portable Agent Plugins v1.0.0 (`agents/`):** Install the `agents/`
     package (`plugin.json`, `mcp.json`, `skills/agentmesh/SKILL.md`, plus
     client compatibility manifests `mcp_config.json`, `gemini-extension.json`,
     and `.claude-plugin/plugin.json` / `.mcp.json`) into Antigravity, Claude
     Code, Codex, Cursor, Gemini CLI, or VS Code. It invokes
     `agentmesh-node mcp-stdio` with zero hardcoded tokens and dynamically
     surfaces private mesh MCP tools whenever `mesh` or `both` mode is active.

## Files

| File | Target Path | Purpose |
| :--- | :--- | :--- |
| `managed-policy.yaml` | `/etc/agentmesh/managed-policy.yaml` (Linux/macOS), `%ProgramData%\agentmesh\managed-policy.yaml` (Windows) | Admin/root-owned Agent Mesh trust-zone lock & workspace policy |
| `antigravity-admin-settings.json` | Antigravity managed `admin_settings.json` | Enforces local gateway URL for Google Antigravity |
| `claude-managed-settings.json` | Claude Code `managed-settings.json` | Enforces `ANTHROPIC_BASE_URL` and status line for Claude Code |

## Quick Verification

After deploying `/etc/agentmesh/managed-policy.yaml` and restarting
`agentmesh-node`:

```bash
agentmesh-node mode            # Should show: Mode: MESH (ORG LOCKED)
agentmesh-node mode public     # Must fail with 403 policy lock error
agentmesh-node detach          # Must fail when forbid_mesh_detach: true
```
