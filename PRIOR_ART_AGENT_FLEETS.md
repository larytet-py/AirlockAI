# Prior art: managing many coding agents (local, remote and cloud)

Research for improving AirlockAI's multi-agent support. Compiled 2026-12-10 from vendor sites, GitHub READMEs and
comparison blogs. Vendor-authored comparisons (Cloudroom, amux, nimbalyst, aq.dev and similar) rank their own product
first; prices, star counts and licenses move fast and sources disagree. Verify before relying on any single number.

Three parts: (1) prior art, (2) a feature set across all of it with what AirlockAI has today, (3) gaps and a proposal.
The clickable mock for part 3 is the Claude artifact "AirlockAI fleet console mock".

## 1. Prior art

The field has about 420 entries in one curated list alone
([andyrewlee/awesome-agent-orchestrators](https://github.com/andyrewlee/awesome-agent-orchestrators), checked
2026-12-10: 8 categories, 426 entries). The tables below name the ones that matter and the representative member of each
family. Use the list for the long tail.

### 1.1 The two examples you named

| Tool | What it is | Notable features |
|---|---|---|
| [Cloudroom](https://www.cloudroom.dev) ([repo](https://github.com/davidondrej/cloudroom), Apache-2.0) | Desktop app plus cloud: each agent is a *thread*, local (your Mac, worktree) or cloud (own Linux sandbox and git branch) | Teleport a thread local<->cloud with uncommitted work; harnesses (Claude Code, Codex, Pi, OpenCode, ...) run unmodified on your own subscription, no token billing; subagent threads on any harness; scheduled automations (down to 1 min, run while the laptop is off); side chat (hidden copy of a thread); cloud environment (tools and keys baked into every sandbox); reach-back from a cloud agent to your Mac; computer use; open-source Core self-hostable; `room-cli thread spawn/tell`. Limit: one thread cannot be shared by several people |
| [herdr](https://herdr.dev) ([repo](https://github.com/herdrdev/herdr), Apache-2.0, Rust) | Terminal multiplexer for agents: background server owns the terminals, so sessions survive disconnects and reboots | Per-agent state *blocked / working / done / idle* detected from the screen, rolled up from pane to tab to workspace; hooks for 18 agents that resume the same session after restart; JSON CLI and Unix-socket API (agents drive herdr: start, prompt, wait-until-state, read output); events stream; git worktree per workspace; saved remote machines over SSH (`herdr --machine`); toast/sound notifications with delay; plugins and marketplace; strict "blocked only on a matched approval UI". Herdr Cloud is "coming soon" |

### 1.2 Local multi-agent managers (terminal and desktop)

Mostly one worktree per agent on one machine. These set the UX baseline.

| Tool | Form | Distinguishing idea |
|---|---|---|
| [claude-squad](https://github.com/smtg-ai/claude-squad) (AGPL-3.0) | tmux TUI | Detached background sessions per worktree, human supervised |
| [dmux](https://github.com/standardagents/dmux) | tmux | New pane plus worktree plus agent in one command |
| [agent-deck](https://github.com/asheshgoplani/agent-deck) | TUI | One list of sessions across Claude, Codex, Gemini, OpenCode |
| [agent-of-empires](https://github.com/agent-of-empires/agent-of-empires) | TUI + web | Same sessions reachable from a phone |
| [agent-session-manager](https://github.com/izll/agent-session-manager) | tmux TUI | Groups, resume/fork, diff review, mobile push |
| [cmux](https://github.com/manaflow-ai/cmux) | macOS terminal (Ghostty) | Vertical tabs, per-agent notifications; cloud VMs are paid and BUSL |
| [pando](https://github.com/xseman/pando), [pohunek](https://github.com/zajca/pohunek) | daemon + TUI/CLI | Sessions persist across restarts; JSON CLI for cross-machine control |
| [ReevesAgents](https://github.com/mertkayacs/reevesagents) | TUI, web, CLI, MCP | An MCP server so agents manage each other |
| [repomon](https://github.com/AliHamzaAzam/repomon) | Rust TUI | Supervises agents across many repos |
| [Craig](https://github.com/hallsamuel90/craig), [Rove](https://github.com/Sma1lboy/rove), [openkanban](https://github.com/TechDufus/openkanban), [pappardelle](https://github.com/chardigio/pappardelle) | TUI | Kanban, issue to worktree to PR to session |
| [Conductor](https://conductor.build) (closed, macOS) | desktop | Worktree per agent, diff review panel, cloud workspaces |
| [Emdash](https://github.com/generalaction/emdash) (Apache-2.0) | desktop | 25+ agent CLIs, tickets from Linear/Jira/GitHub, scheduled runs, SSH remote |
| [Superset / Paradev](https://github.com/ParadevAI/Paradev) | desktop IDE-style | CLI, SDK, MCP server (license reported as ELv2 or MIT; sources disagree) |
| [Sculptor](https://github.com/imbue-ai/sculptor) (Imbue, MIT) | desktop | A Docker container per agent instead of a worktree, syncs back on demand |
| [T3 Code](https://github.com/pingdotgg/t3code) (MIT) | desktop, web, mobile | One control plane over Codex, Claude, Cursor, OpenCode |
| [Paseo](https://github.com/getpaseo/paseo) (Apache-2.0) | desktop + mobile | 40+ agents, triggers from GitHub/Slack/Discord, plugin API, no telemetry |
| [Agent Orchestrator](https://github.com/OrchestratorInc/agent-orchestrator) (Apache-2.0) | desktop daemon | Lead agent spawns workers; watches its PRs and routes failed CI and review comments back |
| [Nimbalyst](https://github.com/nimbalyst/nimbalyst) (MIT; replaced Crystal, Feb 2026) | desktop | Visual workspace, session kanban |
| [Vibe Kanban](https://github.com/BloopAI/vibe-kanban) (Apache-2.0) | web board | Task board for 10+ agents; described as sunsetting |
| [parallel-code](https://github.com/johannesjo/parallel-code), [dev-3.0](https://github.com/h0x91b/dev-3.0), [Prowl](https://github.com/onevcat/Prowl), [Calyx](https://github.com/yuuichieguchi/Calyx) | desktop | Diff + one-click merge; kanban+tmux; live canvas; approval inbox |
| [claude_code_agent_farm](https://github.com/Dicklesworthstone/claude_code_agent_farm) | tmux | 20+ agents, lock-based coordination, heartbeat and context-warning dashboard |
| [orchestrator (orc)](https://github.com/deigant1998/orchestrator), [tmux-orchestrator](https://github.com/twaldin/tmux-orchestrator), [agent-forge](https://github.com/szmajduch/agent-forge), [cc-tmux-worktree-orchestration](https://github.com/zc277584121/cc-tmux-worktree-orchestration) | scripts/plugins | Worktree + tmux recipes; learning extraction; Claude orchestrates Codex workers |
| Claude Code *agent teams* (built in, experimental) | Claude Code | Lead plus teammates without extra tooling |

### 1.3 Remote and mobile control of sessions running elsewhere

| Tool | Idea |
|---|---|
| [Happy](https://github.com/slopus/happy) (MIT) | Run `happy` instead of `claude`; phone/web client, end-to-end encrypted, no telemetry |
| [CloudCLI / claudecodeui](https://github.com/siteboon/claudecodeui) | Self-hosted web UI for sessions and projects, Docker sandbox option |
| HAPI (several forks; official repo not verified), [Happier](https://github.com/happier-dev/happier) | Web/PWA/Telegram control of local Claude/Codex/Gemini sessions |
| [Omnara](https://github.com/omnara-ai/omnara) | Mobile-first control, no desktop cockpit (little current detail found) |
| [amux](https://amux.io) ([mixpeek/amux](https://github.com/mixpeek/amux)) | MIT control plane: session health, task routing, credential scoping, self-healing, mobile dashboard |
| [AgentFleet](https://github.com/Bigheadh/agentfleet) | Self-hosted mobile control plane that schedules agents across *your own machines*; approval requests to the phone |
| Anthropic Remote Control | Exposes the single active session to the Claude mobile app |

### 1.4 Fleet control planes and cloud agent platforms

| Tool | Isolation | Notable |
|---|---|---|
| [stampede](https://github.com/mohar-xe/stampede) | cloud sandbox per task | Control plane: sandboxes, session logs, harness loop, approve-to-PR (early stage) |
| [agentbox](https://github.com/madarco/agentbox) | VM per agent (local Docker or cloud providers) | |
| [Warp Oz](https://www.warp.dev/oz) (open-sourced Apr 2026) | cloud, or your infra | Shareable URL per running agent so teammates follow or take over; shared memory; schedules and triggers |
| [GitHub Agent HQ](https://blog.github.com/news-insights/company-news/welcome-home-agents/) / Copilot `/fleet` | GitHub cloud | "Mission control": assign work to a fleet of agents, track from any device |
| Claude Code on the web (Anthropic) | managed VM (4 vCPU, 16 GB), self-hosted for Team/Enterprise | `--cloud` start, `--teleport` pull to terminal, branch and PR handoff |
| Codex cloud (OpenAI) | container per task, agent phase offline by default | `codex cloud` applies the diff locally |
| Cursor cloud agents | isolated VM | Screenshots and video attached to PRs; "My Machines" runs tool calls on your hardware |
| Devin (Cognition) | VM with shell, browser, IDE | `/handoff` both ways; up to 10 concurrent; sleeps after 30 min idle |
| Jules (Google) | cloud VM | Free daily task allowance; reported sunsetting by end of 2026 (sources disagree) |
| [OpenHands](https://github.com/OpenHands/OpenHands) (MIT) | local or remote runtime | Drives Claude Code/Codex/Gemini via ACP; automations from GitHub/Slack/Jira/Linear |
| Ona (ex-Gitpod) | managed environments | Scheduling, sandboxing, monitoring as plumbing |
| Coder Tasks, Fly Sprites, Claude Managed Agents | | Named by you or the field; no detail found in this pass, not assessed |

### 1.5 Sandboxes as a service (the substrate)

[E2B](https://e2b.dev) (Firecracker microVM, fork a running sandbox with memory, 24 h cap), [Daytona](https://www.daytona.io)
(long-lived workspaces, containers by default), [Modal](https://modal.com) (GPUs, gVisor), Cloudflare Sandbox, Vercel
Sandbox, Beam. Comparisons:
[LogRocket](https://blog.logrocket.com/comparing-ai-agent-sandbox-platforms-e2b-modal-daytona-and-more/),
[bug0](https://bug0.com/blog/ai-sandbox-coding-agents),
[Superagent benchmark](https://www.superagent.sh/blog/ai-code-sandbox-benchmark-2026),
[DEV: 7 best sandboxes](https://dev.to/kevin_menesesgonzlez/7-best-code-sandboxes-for-ai-agents-in-2026-e2b-alternatives-compared-9k0).
Cold-start numbers disagree between sources by 5x; treat as unverified.

### 1.6 Gateways and governance (closest to AirlockAI's core)

| Tool | Idea |
|---|---|
| [agentgateway](https://github.com/agentgateway/agentgateway) (Linux Foundation / AAIF) | Proxy for LLM, MCP and A2A traffic with guardrails and observability |
| [Obot](https://obot.ai) | Open-source MCP gateway and control plane: RBAC, audit log |
| Docker MCP Gateway | Each MCP server in its own container, signed images, secrets injection |
| IBM ContextForge | MCP registry and proxy with governance |
| Kong / Lunar MCP plugins | Governance mostly in paid tiers |
| [Bernstein](https://github.com/sipyourdrink-ltd/bernstein) | Deterministic scheduler (no model in the loop), janitor checks tests/types/lint before merge |
| Fleet-plane papers (arXiv: KedgeFlow and a data-governance survey) | Policy engine, quarantine, trace store, multi-person approval, immutable log, JIT privilege: a control list, nothing shipped |

### 1.7 Swarm and loop runners (orchestration patterns, not isolation)

gastown, ralph-orchestrator / ralph-tui, claude-flow (ruflo), multi-agent-shogun, CAO (CLI Agent Orchestrator), crewAI,
Mastra, agent-swarm, hcom (inter-agent messaging), [herdr-team](https://github.com/harry81/herdr-team) (planner/worker/reviewer
crew), [herdr-synapse](https://github.com/vitalysim/herdr-synapse) (shared board, human-owned charter, idle-gated message
delivery). Full list in the awesome list's "Multi-Agent Swarms" and "Autonomous Loop Runners" sections.

### 1.8 Articles worth reading

- [Cloudroom: best open-source agent orchestrators](https://www.cloudroom.dev/blog/open-source-agent-orchestrators) and [cloud coding agents compared](https://www.cloudroom.dev/blog/cloud-coding-agents-compared) (vendor)
- [Addy Osmani: The Code Agent Orchestra](https://addyosmani.com/blog/code-agent-orchestra/)
- [Nimbalyst: best agent management tools 2026](https://nimbalyst.com/blog/best-agent-management-tools-2026/)
- [GitKraken: 7 best multi-repo orchestration tools](https://www.gitkraken.com/blog/7-best-multi-repo-ai-agent-orchestration-tools-2026)
- [DEV: managing parallel AI coding agents](https://dev.to/stravukarl/best-tools-for-managing-parallel-ai-coding-agents-in-2026-14l8)
- [Augment: 9 open-source orchestrators](https://www.augmentcode.com/tools/open-source-agent-orchestrators)
- [MindStudio: parallel agentic development with git worktrees](https://www.mindstudio.ai/blog/parallel-agentic-development-git-worktrees)
- [pkarnal: running 20 agents in parallel](https://pkarnal.com/blog/parallel-ai-agents), [Botmonster: patterns that work](https://botmonster.com/ai/code-agent-orchestra-patterns-multiple-ai-developers-parallel/)
- [OpenComputer: 23 cloud coding agents compared](https://opencomputer.dev/compare/), [amux: background agents compared](https://amux.io/guides/background-agents-compared/), [aq.dev: what is an agent fleet](https://aq.dev/glossary/agent-fleet/), [AgentConn: the agent-of-agents problem](https://agentconn.com/blog/agent-of-agents-fleet-orchestration-background-agents-2026/)
- Note: no Medium article specific to this topic was found by search. The Medium search returned the blogs above. A
  targeted Medium and GitLab sweep is still open (GitLab turned up nothing; every hit was on GitHub).

### 1.9 Coverage and gaps in this research

- Read in full: Cloudroom blog and docs index, herdr docs (TUI), the awesome list. Everything else is from search
  snippets only and was not opened.
- Not assessed: Coder Tasks, Fly Sprites, Claude Managed Agents, Terragon, Factory, Kubernetes Agent Sandbox, kagent,
  nono, Docker sandboxes.
- Nothing found on GitLab. Searches targeted GitHub-hosted projects; a `site:gitlab.com` sweep was not done.

## 2. Feature set across the tools

Every ID below is tagged in the mock; turn on "Show feature IDs" in its sidebar. Legend for the last column: **Have** = in AirlockAI today per README/SPEC/UI refactor spec; **Partial**; **Gap**.
"Have" is judged from the repo docs, not by running the code.

### A. Inventory and lifecycle

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| A1 | Single fleet list of every agent session across all nodes, with status | all | Have (EC2/PROD tabs) |
| A2 | Spawn one or N sessions (one click, multi-select nodes) | Claude Squad, Emdash, Cloudroom | Have (`s` key, bulk bar) |
| A3 | Session templates (image, mounts, skills, mode, budget) | Cloudroom env, Emdash `.emdashrc`, Superset | Partial (modes, operations) |
| A4 | Named sessions, click-to-rename, stable ssh name | herdr, Cloudroom | Have |
| A5 | Survive disconnect; restore after server restart and resume the agent session | herdr, Pando, pohunek | Gap |
| A6 | Move a session between machines (teleport) with uncommitted work | Cloudroom, Claude web, Devin | Gap |
| A7 | Fork / side chat / clone a session | Cloudroom, Claude Squad | Gap |
| A8 | Scheduled and triggered runs (cron, GitHub, Slack, Jira) | Cloudroom, Emdash, Paseo, OpenHands, Oz | Gap |
| A9 | Idle sleep and auto-cleanup of stale sessions; TTL | Devin, Daytona | Partial ("remove N not running") |
| A10 | Groups / workspaces (by repo, task, goal) | herdr, ASM, herduck | Gap |
| A11 | Per-template setup script and baked-in tools/secrets for each sandbox | Emdash `.emdashrc`, Cloudroom cloud environment | Gap |

### B. Status and attention

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| B1 | Agent state: blocked / working / done / idle / unknown, with rollup to node and group | herdr | Partial (running/stopped, waiting count on PROD) |
| B2 | "Needs you" inbox: approvals, questions, failures in one queue | Calyx, herdr, AgentFleet | Partial (approvals queue on PROD) |
| B3 | Notifications: toast, sound, OS, mobile push; delay to avoid flapping | herdr, ASM, AgentFleet | Gap |
| B4 | Done-but-unseen marker | herdr | Gap |
| B5 | Context-window and heartbeat warnings, stuck detection | agent_farm, amux | Gap |
| B6 | Per-node load and disk | (rare) | Have (nodes table) |
| B7 | Explain why a session is in its state; strict "blocked"; idle is not authorization | herdr `agent explain` | Gap |
| B8 | Stuck detection: alive but no output for N minutes | agent_farm heartbeat | Gap |

### C. Interaction

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| C1 | Attach a terminal (ssh pill, copy command) | herdr, tmux tools | Have |
| C2 | Open the agent UI in the browser (web terminal) | claudecodeui, Happy | Have ("open claude") |
| C3 | Broadcast one prompt to many agents; send text/keys to one | herdr, Squad | Gap |
| C4 | Read an agent's recent output without attaching (peek) | herdr, Oz | Gap |
| C5 | Mobile/PWA control, approve from the phone | Happy, Omnara, Paseo, AgentFleet | Gap |
| C6 | Shareable read-only or takeover link to one session | Oz, Cloudroom (not yet multi-user) | Gap (SPEC 12.2 "not built") |
| C7 | Keyboard-first (j/k, x, palette) | herdr, Squad | Have (P8) |
| C8 | Command palette and search across sessions and transcripts | (common in desktop tools) | Gap |

### D. Isolation and work product

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| D1 | Sandbox per agent (container/microVM), no host access | Sculptor, E2B, Cloudroom | Have (core) |
| D2 | Network egress allowlist with proof | (almost none) | Partial (nftables + SNI; proxy logging planned) |
| D3 | Git worktree/branch per session | nearly all local tools | Partial (git MCP commit_push) |
| D4 | Diff review, one-click PR/merge | Conductor, parallel-code | Gap |
| D5 | CI/review feedback routed back to the owning agent | Agent Orchestrator | Gap |
| D6 | Per-session secrets scoping, redaction | amux, Docker MCP Gateway | Have (redact, credentials from env) |
| D7 | Collision detection: two sessions editing the same files in one repo | agent_farm (locks) | Gap |
| D8 | Quality gate (tests, lint, types, CI) before PR or merge | Bernstein janitor, Cursor PR evidence | Gap |

### E. Orchestration

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| E1 | Task board / issue-tracker intake (Linear, Jira, GitHub) | Emdash, Vibe Kanban, Cyrus | Partial (Jira tool, read) |
| E2 | Lead agent spawns subagents on any harness | Cloudroom, Agent Orchestrator | Gap |
| E3 | Inter-agent messaging, shared board, idle-gated delivery | herdr-synapse, hcom | Gap |
| E4 | Agents drive the manager through CLI/socket/MCP (spawn, prompt, wait-until) | herdr, Cloudroom `room-cli`, ReevesAgents | Gap |
| E5 | Multi-harness: Claude Code, Codex, Gemini, OpenCode... | all | Partial (Claude Code image) |
| E6 | Roles (planner/worker/reviewer) | herdr-team, Bernstein | Gap |
| E7 | Shared learnings extracted at session end, human-approved before sharing | orc, Oz shared memory | Gap |

### F. Governance (where AirlockAI leads)

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| F1 | Human approval for mutating calls, two-click | Oz (partial), AgentFleet | Have |
| F2 | Per-environment tool allowlist, rate limits | agentgateway, Obot | Have |
| F3 | Tamper-evident audit chain, export | papers only | Have (hash chain; share/replay not built) |
| F4 | Budgets and quotas per session or fleet; kill switch | Oz, amux | Partial |
| F5 | Policy as code, shared config file | agentgateway | Have (airlock.yaml) |
| F6 | Canary secrets, injection regression corpus | none | Idea (README) |
| F7 | Live session replay / timeline | Oz, OrcaReplay | Gap (SPEC 11.2 "not built") |
| F8 | Skill/MCP vetting before mount | SkillSpector | Idea |
| F9 | RBAC / multi-user, SSO | Obot, Oz | Gap (SPEC 12) |

### G. Observability

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| G1 | Cost and token use per session and per fleet | amux, Oz, Cloudroom credits | Partial (usage stats SPEC 7.8) |
| G2 | Transcript search across sessions | agent-console, Oz | Gap |
| G3 | OpenTelemetry export | Grafana agent o11y | Gap |

### H. Extensibility, MCP and multi-machine

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| H1 | Documented API with JSON schema, event stream | herdr socket API | Partial (REST) |
| H2 | Plugins / marketplace, hooks on events | herdr, Paseo | Partial (tool SDK) |
| H3 | Saved remote machines, reconnect, per-machine health | herdr, AgentFleet, Emdash | Have (nodes) |
| H4 | Cloud capacity on demand (start/stop EC2, credits) | Cloudroom, Daytona | Partial (aws start) |
| H5 | One MCP registry: servers, auth, per-tool allowlist (read, mutating) | agentgateway, Obot, Docker MCP Gateway | Partial (gateway tool allowlist) |
| H6 | Per-session MCP connect flow with browser sign-in; token held per session, never the password | reference MCP gateway (internal, browser sign-in) | Gap |
| H7 | MCP calls approved from the common inbox and joined to the session audit | reference MCP gateway (internal, browser sign-in) | Partial (gateway approvals) |

### I. Shared hosts and multi-user

| # | Feature | Seen in | AirlockAI |
|---|---|---|---|
| I1 | Host capacity: session slots, load and disk per node, per-user quotas | Devin (10 concurrent), Daytona | Gap |
| I2 | Ownership: mine/all filter, per-session visibility, operators vs viewers | Obot RBAC, Oz | Gap |

## 3. Where AirlockAI should go

AirlockAI's differentiator is already the boundary (egress, approvals, audit). Nobody in sections 1.2 to 1.4 enforces
policy below the harness; nobody in 1.6 manages a fleet of sessions. The shortest path to a better product is to take the
fleet UX from herdr and Cloudroom and put it on top of that boundary.

Proposed order (not decided):

1. **Agent state model and the "needs you" inbox** (B1, B2, B4): blocked/working/done/idle per session, rolled up to
   node. Highest value per effort; the gateway already knows when a call is waiting for approval, so "blocked" can be
   exact instead of screen-scraped.
2. **Peek, send, broadcast** (C3, C4): read the last N lines of any session, send a prompt to one or many, with
   audit entries. Also the base for E4.
3. **Persistence and resume** (A5) and **groups** (A10).
4. **Scheduled runs and triggers** (A8) as session templates with a budget (A3, F4).
5. **Fleet API and CLI for agents** (E4, H1): `airlock session spawn|tell|wait|read` with JSON, so a lead agent can
   run subagents, every spawn passing through the same policy.
6. **Governance views nobody else has**: live replay (F7), per-session egress timeline (D2), canary alerts (F6),
   cost per session (G1).
7. **Teleport and sharing** (A6, C6) last; both depend on multi-user (F9).

Security note for the mock and for any build: inter-agent messaging (E3) and broadcast (C3) are prompt-injection paths.
Messages from one agent to another are untrusted input to the receiver, and a spawn from an agent must inherit the
parent's limits, never exceed them.
