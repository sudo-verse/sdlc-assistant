# 🛡️ SDLC Assistant

> **AI-powered Secure SDLC scanning, analysis, and remediation tool.**

SDLC Assistant scans your Python repositories for security vulnerabilities using industry-standard tools (Semgrep + Bandit), enriches findings with AI-powered analysis (OpenAI or Groq), and generates professional markdown security reports.

---

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔍 **Dual Scanner** | Runs both Semgrep and Bandit for comprehensive coverage |
| 🤖 **AI Analysis** | Explains vulnerabilities, classifies severity, detects false positives |
| 📝 **Markdown Reports** | Professional security reports with executive summaries |
| 🔄 **CI/CD Ready** | GitHub Actions workflow included |
| 🎛️ **Flexible CLI** | Three commands: `scan`, `analyze`, `report` |
| 🔌 **Multi-Provider** | Supports OpenAI and Groq AI backends |
| 📦 **Clean Architecture** | Modular design with proper Python packaging |

---

## 🚀 Quick Start

### Prerequisites

- Python 3.10+
- An OpenAI or Groq API key

### Installation

```bash
# Clone the repository
git clone https://github.com/your-org/sdlc-assistant.git
cd sdlc-assistant

# Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/macOS
# venv\Scripts\activate   # Windows

# Install the package with dependencies
pip install -e .

# Install security scanners
pip install semgrep bandit
```

### Configuration

```bash
# Copy the environment template
cp .env.example .env

# Edit .env and set your API key
# For OpenAI:
#   OPENAI_API_KEY=sk-your-key-here
#   AI_PROVIDER=openai
#
# For Groq:
#   GROQ_API_KEY=gsk_your-key-here
#   AI_PROVIDER=groq
```

---

## 📖 Usage

### 1. Scan Only (No AI)

Run Semgrep and Bandit, display findings in a table:

```bash
sdlc-assist scan ./samples
sdlc-assist scan ./your-project --scanner semgrep
sdlc-assist scan ./your-project --scanner bandit
```

### 2. Scan + AI Analysis

Scan and enrich findings with AI-powered explanations:

```bash
sdlc-assist analyze ./samples
sdlc-assist analyze ./samples --provider groq
sdlc-assist analyze ./samples --max-findings 10
```

### 3. Full Report

Scan, analyze, and generate a markdown report:

```bash
sdlc-assist report ./samples
sdlc-assist report ./samples --output ./my-reports
sdlc-assist report ./samples --no-ai  # scanner-only report
```

### Verbose Mode

```bash
sdlc-assist -v scan ./samples
```

---

## 📁 Project Structure

```
security/
├── pyproject.toml              # Python packaging configuration
├── .env.example                # Environment variable template
├── .github/
│   └── workflows/
│       └── security-scan.yml   # CI/CD pipeline
├── src/
│   └── sdlc_assistant/
│       ├── cli.py              # Click-based CLI entry point
│       ├── config.py           # Settings and logging configuration
│       ├── scanner/
│       │   ├── models.py       # Finding/ScanResult data models
│       │   ├── semgrep.py      # Semgrep integration
│       │   ├── bandit.py       # Bandit integration
│       │   └── parser.py       # Result aggregation and deduplication
│       ├── ai/
│       │   ├── client.py       # Unified OpenAI/Groq client
│       │   ├── analyzer.py     # Vulnerability analysis engine
│       │   └── prompts.py      # Prompt templates
│       ├── reports/
│       │   ├── generator.py    # Markdown report renderer
│       │   └── templates.py    # Jinja2 report templates
│       └── github/             # GitHub integration utilities
├── samples/
│   ├── vulnerable_app.py       # Intentionally vulnerable code (CLI/backend)
│   └── vulnerable_web.py       # Intentionally vulnerable Flask app
└── tests/
```

---

## 🧩 Architecture

```
┌─────────────┐     ┌──────────────┐     ┌─────────────┐
│   CLI       │────▶│   Scanner    │────▶│  AI Module   │
│  (Click)    │     │  Semgrep +   │     │  OpenAI /    │
│             │     │  Bandit      │     │  Groq        │
└──────┬──────┘     └──────┬───────┘     └──────┬───────┘
       │                   │                    │
       │            ┌──────▼───────┐     ┌──────▼───────┐
       └───────────▶│   Parser     │────▶│   Reports    │
                    │  Normalize   │     │  Markdown    │
                    │  Deduplicate │     │  Generator   │
                    └──────────────┘     └──────────────┘
```

**Data Flow:**
1. CLI invokes scanners → JSON output captured
2. Parser normalizes findings into unified `Finding` model
3. AI module enriches each finding (explanation, severity, false positive, remediation)
4. Report generator renders findings into polished markdown

---

## 🔑 Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `AI_PROVIDER` | No | `openai` | AI backend: `openai` or `groq` |
| `OPENAI_API_KEY` | If OpenAI | — | OpenAI API key |
| `OPENAI_MODEL` | No | `gpt-4o` | OpenAI model name |
| `GROQ_API_KEY` | If Groq | — | Groq API key |
| `GROQ_MODEL` | No | `llama-3.1-70b-versatile` | Groq model name |
| `LOG_LEVEL` | No | `INFO` | Logging level |
| `REPORTS_DIR` | No | `reports_output` | Default report output directory |

---

## 🔄 CI/CD Integration

The included GitHub Actions workflow (`.github/workflows/security-scan.yml`):

1. Runs on every push/PR to `main`
2. Installs scanners and SDLC Assistant
3. Scans with Semgrep and Bandit
4. Generates AI-enriched report (if API key is configured)
5. Uploads report as a pipeline artifact
6. **Fails the build** if critical findings are detected

### Setup

1. Go to **Settings → Secrets → Actions** in your GitHub repo
2. Add `OPENAI_API_KEY` (or `GROQ_API_KEY`) as a secret
3. Push to `main` — the workflow runs automatically

---

## 🧪 Testing with Sample Apps

The `samples/` directory contains intentionally vulnerable code:

| File | Vulnerabilities |
|------|----------------|
| `vulnerable_app.py` | SQL injection, command injection, hardcoded secrets, pickle deserialization, path traversal, weak crypto, insecure random, eval/exec |
| `vulnerable_web.py` | XSS, SSRF, open redirect, insecure file upload, info disclosure, insecure cookies, XXE |

```bash
# Test the full pipeline against samples
sdlc-assist report ./samples --output ./test-reports
```

---

## 🔮 Roadmap

- [x] CLI interface with scan/analyze/report
- [x] Semgrep + Bandit integration
- [x] OpenAI + Groq AI analysis
- [x] Markdown report generation
- [x] GitHub Actions CI/CD
- [ ] FastAPI REST API wrapper
- [ ] SARIF output format
- [ ] PR comment integration
- [ ] Custom rule configuration
- [ ] Historical trend tracking

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.
