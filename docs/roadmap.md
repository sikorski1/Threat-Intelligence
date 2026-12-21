# Development Roadmap

Open-ended task plan for extending the Threat Intelligence prototype across two rounds. Each track defines clear ownership boundaries and goals while leaving implementation details, libraries, and UX decisions open to the owner.

## Current Baseline

Already implemented in the repository:

- Bottom-right floating macOS developer HUD with menu bar agent, global hotkey, and native Metal SDF + Perlin-noise perimeter effects (`src/ui/`, `src/platform/`).
- Linux platform scaffold with Unix-domain-socket toggle IPC (`src/platform/linux.rs`, `--toggle` / `--new` / `--quit`).
- Indicator detection for IPv4, IPv6, domains, MD5/SHA-1/SHA-256 hashes, CVEs, and npm/PyPI packages (`src/core/analysis.rs`).
- VirusTotal lookup for IPs, domains, and hashes (`src/intelligence/virustotal.rs`).
- Pluggable AI analyst supporting local Ollama (`AI_PROVIDER=ollama`, default) and Google Gemini Flash (`AI_PROVIDER=gemini`) (`src/ai/`).

---

## Pre-Round 1 Sync (30 min)

Before starting Round 1, agree on one shared **multi-source evidence contract** in `src/intelligence/mod.rs` (how any source returns normalized facts, raw LLM context, source references, and non-fatal errors) so all three Round 1 tracks integrate cleanly with minimal merge conflicts.

---

## Round 1 — 3 People (Multi-Source Core, Vulnerabilities & Persistence)

**Goal:** Support every detected indicator type (IP, domain, hash, CVE, software package) end-to-end with local caching, persistent lookup history, and grounded multi-source AI analysis across both Ollama and Gemini.

### Person 1 — Multi-Source Analysis Engine & AI Grounding
- **Ownership:** `src/core/`, `src/ai/`
- **Mission:** Generalize the analysis pipeline and both AI backends (`ollama` and `gemini`) from single-source VirusTotal evidence to multiple concurrent sources, with resilient partial-failure handling and deterministic post-LLM risk/grounding guardrails.
- **Open to decide:**
  - How evidence from heterogeneous sources is normalized and presented to the model.
  - How missing, stale, or conflicting signals affect confidence and risk scoring.
  - Concurrency model and live per-source progress reporting for the HUD.
  - Additional indicator formats worth supporting (e.g., extra package ecosystems, URLs, defanged IOCs).

### Person 2 — CVE & Package Vulnerability Intelligence
- **Ownership:** `src/intelligence/` *(existing stubs: `nvd.rs`, `cisa.rs`, plus package advisories)*
- **Mission:** Implement real vulnerability and software supply-chain lookups for CVEs and `package@version` indicators using public sources, with rate-limit resilience and offline fixture tests.
- **Open to decide:**
  - Which public sources and ecosystems to prioritize (e.g., NVD, CISA KEV, OSV.dev, GitHub Advisories).
  - Which fields and remediation signals matter most to developers.
  - How package advisories cross-reference CVEs and active exploitation status.

### Person 3 — Local Persistence, Caching & History
- **Ownership:** `src/storage/` *(existing stub: `sqlite.rs`)*
- **Mission:** Cache upstream responses locally to protect free-tier API quotas (VirusTotal, NVD, Gemini) and persist past reports across restarts so developers can revisit previous checks instantly.
- **Open to decide:**
  - Storage engine, file location, and schema design.
  - Per-source TTL strategy and force-refresh semantics.
  - History listing, deduplication, and search/filter capabilities.

### Round 1 Integration Flow
Merge Person 3 (storage) and Person 2 (CVE/package sources) first, then Person 1 wires them into the core pipeline and AI prompts.

---

## Round 2 — 4 People (Corroboration, Cross-Platform UX, Evaluation & Deliverables)

**Goal:** Remove single-source blind spots, polish daily-driver ergonomics across macOS and Linux, systematically evaluate local vs. cloud AI quality, and complete documentation and packaging deliverables.

### Person 1 — Threat Corroboration & Local Pre-Flight Intelligence
- **Ownership:** `src/intelligence/`
- **Mission:** Reduce reliance on VirusTotal alone for IPs, domains, and hashes by adding offline classification (private/loopback/reserved indicators) and secondary public threat feeds, explicitly surfacing both corroboration and conflicts.
- **Open to decide:**
  - Which free/low-friction feeds provide the strongest complementary signal.
  - How disagreements between sources should be represented across evidence, hypotheses, and gaps.

### Person 2 — HUD UX Polish & Linux Experience
- **Ownership:** `src/ui/`, `src/platform/linux.rs`
- **Mission:** Connect the HUD to multi-source progress, cached/historical lookups, active AI provider visibility (`local` vs. `cloud`), richer CVE/package report affordances, and elevate Linux from basic scaffold to a smooth daily-driver experience.
- **Open to decide:**
  - History and settings interaction design inside the HUD.
  - Optional CLI output mode for scripts and CI pipelines.
  - Linux tray and window-positioning strategy across X11 and Wayland.
  - Optional WGSL/`wgpu` port of the subtle perimeter aura effects on Linux.

### Person 3 — Evaluation Harness, Adversarial Suite & Local-vs-Cloud Benchmark
- **Ownership:** `tests/`, `eval/`, prompt refinements in `src/ai/`
- **Mission:** Build a representative offline test suite (benign, malicious, actively exploited, ambiguous/missing, conflicting, and prompt-injection scenarios) and benchmark local Ollama models against Gemini Flash on schema compliance, calibration, grounding, injection resistance, and latency.
- **Open to decide:**
  - Benchmark dataset composition and ground-truth labeling.
  - Scoring rubric and automated evaluation runner format.
  - Which local and cloud models to compare.

### Person 4 — Architecture Docs, Security/Limitations Report & Release Packaging
- **Ownership:** `docs/`, packaging scripts, `README.md`
- **Mission:** Deliver the architecture documentation, threat model and limitations report (explicitly covering local Ollama vs. cloud Gemini privacy trade-offs, feed blind spots, and human-in-the-loop safety), clean packaging for macOS and Linux, and end-to-end QA.
- **Open to decide:**
  - Documentation structure and system diagrams.
  - Packaging and onboarding ergonomics for macOS and Linux.
  - End-to-end QA checklist and demo walkthrough scenarios.

### Round 2 Integration Flow
Land Person 1 (extra feeds + pre-flight) early so Person 2 (HUD + Linux) and Person 3 (evaluation suite) build against full multi-source reports; Person 4 finalizes docs, packaging, and QA.
