# 📖 How to Use SDLC Assistant

SDLC Assistant is an AI-powered CLI tool designed to run security scans (Semgrep and Bandit) on your Python codebase and use AI to enrich the findings with explanations, false-positive detection, and remediation steps.

This guide will walk you through setting up and using the tool.

---

## 1. Setup and Configuration

### Environment Variables
SDLC Assistant requires a `.env` file in the root of the project to configure your AI provider and API keys.

1. Copy the example configuration:
   ```bash
   cp .env.example .env
   ```

2. Open the `.env` file and set your desired AI provider. The tool supports **OpenAI**, **Groq**, and **Gemini**.

#### Using Groq (Recommended for free/fast inference)
```env
AI_PROVIDER=groq
GROQ_API_KEY=gsk_your_groq_api_key_here
GROQ_MODEL=llama-3.3-70b-versatile
```

#### Using Gemini
```env
AI_PROVIDER=gemini
GEMINI_API_KEY=AIza_your_gemini_api_key_here
GEMINI_MODEL=gemini-2.0-flash
```

#### Using OpenAI
```env
AI_PROVIDER=openai
OPENAI_API_KEY=sk-your_openai_api_key_here
OPENAI_MODEL=gpt-4o
```

---

## 2. CLI Commands

The CLI provides three primary commands, increasing in the amount of work they perform:

### Command 1: `scan` (Fastest, No AI)
Use this command to simply run the underlying scanners (Semgrep and Bandit) and merge their results into a deduplicated table in your terminal. No AI API calls are made.

```bash
# Scan a specific directory
sdlc-assist scan ./my-project

# Run only a specific scanner
sdlc-assist scan ./my-project --scanner semgrep
```

### Command 2: `analyze` (Scan + AI Output to Terminal)
Use this command to run the scanners and then immediately send the findings to the AI for analysis. The results are printed to your terminal.

```bash
# Scan and analyze
sdlc-assist analyze ./my-project

# Override the AI provider specified in your .env file
sdlc-assist analyze ./my-project --provider groq

# Limit the number of findings sent to the AI to save API costs/rate limits
sdlc-assist analyze ./my-project --max-findings 5
```

### Command 3: `report` (Scan + AI + Markdown File)
Use this command to run the full pipeline. It scans the code, analyzes the findings with AI, and generates a beautifully formatted Markdown report containing an executive summary, risk ratings, and detailed remediation steps.

```bash
# Generate a full AI-enriched report
sdlc-assist report ./my-project

# Specify the output directory for the report
sdlc-assist report ./my-project --output ./security-reports

# Generate a markdown report WITHOUT using AI (scanner results only)
sdlc-assist report ./my-project --no-ai
```

---

## 3. Advanced Usage & Examples

### Verbose Logging
If you are encountering issues or want to see the underlying scanner commands being executed, append the `-v` or `--verbose` flag before the command:

```bash
sdlc-assist -v report ./my-project
```

### Testing the Tool
The repository includes intentionally vulnerable code for you to test the tool against.

```bash
# Run a full report against the sample vulnerable applications
sdlc-assist report ./samples --provider groq --max-findings 10
```
This will generate a detailed markdown file in the `reports_output/` directory containing AI explanations for SQL injection, command injection, and more.

---

## 4. Understanding the Report

When you run `sdlc-assist report`, the generated Markdown file will contain:

1. **Executive Summary**: A high-level overview of the scan, including total findings categorized by severity.
2. **Overall Risk Rating**: An automatically calculated risk score based on the density and severity of the findings.
3. **Findings Detail**: For each vulnerability found:
   - **Scanner Info**: Which scanner found it, the rule ID, and the exact file/line location.
   - **Vulnerable Code**: A snippet of the problematic code.
   - **🤖 AI Analysis**:
     - **Explanation**: Why the code is insecure.
     - **Impact**: What an attacker could do with it.
     - **False Positive Assessment**: Whether the AI believes the scanner made a mistake.
     - **Recommended Fix**: Code snippets showing exactly how to patch the vulnerability.

---

## 5. CI/CD Integration (GitHub Actions)

SDLC Assistant is designed to run in your CI/CD pipelines. A GitHub Actions workflow is already provided in `.github/workflows/security-scan.yml`.

To enable it:
1. Go to your GitHub Repository Settings.
2. Navigate to **Secrets and variables** > **Actions**.
3. Add a New Repository Secret:
   - Name: `GROQ_API_KEY` (or `OPENAI_API_KEY` depending on your provider)
   - Value: Your actual API key.
4. The pipeline will now run automatically on pull requests to the `main` branch. It will generate the markdown report and upload it as a build artifact. If any "Critical" vulnerabilities are found, it will automatically fail the build to prevent insecure code from being merged.
