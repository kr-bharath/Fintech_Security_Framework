# Fintech AI Security Testing Framework

## Professional API Security Testing Framework for Fintech Applications

## 1. What is this Project?

The **Fintech AI Security Testing Framework** is a professional API security testing suite specifically designed for Fintech Applications. It is a comprehensive 4-phase framework combining:

- **Phase 1**: Behavior-Driven Development (BDD) based API testing using Python's Behave framework.
- **Phase 2**: Professional HTML reporting utilizing Allure to document vulnerabilities with full evidence.
- **Phase 3**: AI-powered dynamic payload generation using OpenAI's GPT-4o-mini to fuzz endpoints with sophisticated attacks.
- **Phase 4**: Machine Learning-based anomaly detection using an Isolation Forest model to baseline normal behavior and detect unusual patterns in API responses.

## 2. Why Have We Implemented This Project?

Traditional security testing often relies on static, hardcoded payloads that are easily bypassed once identified. We implemented this project to bridge the gap between traditional security testing and modern AI capabilities. By dynamically generating payloads and employing machine learning analysis, the suite creates a smart, self-evolving testing environment. It goes beyond static checks, learning what normal behavior looks like, and generates sophisticated payloads to detect complex vectors like Logic Flaws, Insecure Direct Object References (IDOR), SQL Injections, and Cross-Site Scripting (XSS) before malicious actors can exploit them in a real-world scenario.

### What is the Use of This Project?

This project is strategically used to proactively discover and log security vulnerabilities within a financial application (specifically simulating against the built-in `fake_bank_api`). It automates the process of penetration testing for REST APIs by:

- Catching security regressions when new code is deployed.
- Evaluating the resilience of APIs against high-impact vulnerabilities highlighted in the OWASP Top 10.
- Providing security researchers and developers with clear evidence via interactive Allure Reports and an SQLite database (`findings.db`) of discovered vulnerabilities, simplifying the remediation process.

### What is the Real Outcome of This Project?

By deploying this framework in a CI/CD pipeline or running it on local developer environments, the tangible outcomes are:

- **Automated Vulnerability Detection**: Automatically finding critical flaws (like SQLi, Auth bypass, or IDOR) without requiring manual pentesting.
- **Comprehensive Audit Trail**: Generating dashboards and databases that capture the exact payloads and responses that caused failures, saving valuable time during debugging and remediation.
- **Advanced Threat Simulation**: Uncovering edge-case vulnerabilities that static scanners typically miss. This is achieved via generative AI payloads and by detecting subtle zero-day anomalies using ML models.

## 3. Project Structure

```text
fintech-security-framework/
├── config/                # Configuration files
├── features/              # BDD feature files (Gherkin)
├── steps/                 # Step definitions (Python)
├── api_client/            # HTTP client layer
├── ai_engine/             # AI payload generator (Phase 3)
├── ml_engine/             # ML anomaly detector (Phase 4)
├── utils/                 # Utilities (logging, DB, config)
├── fake_bank_api/         # Vulnerable target application
├── data/                  # Database and results
└── reports/               # Generated reports
```

## 4. Features and Test Cases

### Security Vulnerabilities Tested

- **SQL Injection** (OWASP A03:2021)
- **IDOR** - Insecure Direct Object References (OWASP A01:2021)
- **XSS** - Cross-Site Scripting (OWASP A03:2021)
- **Error Disclosure** (OWASP A05:2021)
- **Authentication Bypass**
- **Buffer Overflow**

### Clear Explanation of Each Test Case

The framework is divided into distinct feature areas, testing various critical endpoints:

#### A. Account Balance API (IDOR and Extractor Tests)

- **Own account access (Baseline)**: Verifies that an authenticated user can successfully retrieve their own account balance.
- **IDOR (Cross-User Access)**: Ensures a user cannot view another user's balance or an administrator's account data (returns HTTP 403 Forbidden). Tests for Insecure Direct Object References.
- **Sequential Enumeration**: Ensures the API blocks attackers from guessing valid account numbers by trying sequential IDs (`ACC0002`, `ACC0003`, etc.).
- **Path Traversal on Account ID**: Uses payloads like `../admin` or `../../etc/passwd` to ensure directory traversal attacks don't leak backend file contents.
- **SQL Injection on Path Parameter**: Attempts SQLi via the account ID path parameter (e.g., `' OR '1'='1`) to verify the database doesn't crash or leak data.

#### B. Authentication API (Login Fuzzing)

- **Valid/Invalid Login**: Verifies correct credentials return a valid JWT token, and wrong credentials return a 401 Unauthorized.
- **SQL Injection Bypass**: Tests if feeding SQL commands into the email field (e.g., `' OR '1'='1'--`) allows bypassing the login mechanism.
- **Error Suppression**: Ensures the API does not leak stack traces or SQL syntax errors if a bad payload is sent, which could assist an attacker.
- **Authentication Bypass (Empty Credentials)**: Tests if sending blank usernames and passwords allows unexpected logical bypasses.
- **Buffer Overflow**: Sends extremely long strings (5000+ characters) in the email field to ensure the backend handles large inputs gracefully without crashing with an HTTP 500 error.

#### C. Payment Transfer API (Fuzzing and Anomaly Detection)

- **Valid Transfer**: Verifies a normal monetary transfer between accounts works as expected.
- **SQL Injection on Amount Field**: Attempts to manipulate the database query by passing SQLi sequences directly into the numeric amount field.
- **Input Validation (Negative/Zero Amounts)**: Tests boundary conditions like `-500` or `0` to ensure the logic rejects bad transactions to prevent money duplication flaws.
- **XSS in Description**: Sends cross-site scripting payloads (e.g., `<script>alert('xss')</script>`) in the transaction description to verify that the server properly sanitizes output.
- **Buffer Overflow on Reference**: Sends 10,000+ characters in the payment reference field to check application stability under load.
- **AI and ML Enhanced Tests (Phase 3 and 4)**: Dynamically generates 20 SQL injection payloads via GPT-4o-mini and fires them at the transfer endpoint to test resilience against novel attacks. Concurrently, the ML Isolation Forest model analyzes the network response times and structures to flag anomalous behavior.

### What is the Use of Implementation?

The implementation structurally merges industry best practices into a unified ecosystem:

- **Behave (Python)** ensures tests are written in readable Gherkin syntax. This enables non-technical stakeholders (Product Managers, Compliance teams) to understand exactly what security controls are being tested.
- **Allure Integration** makes it possible to format findings into visual evidence. It easily attaches payloads, server logs, and HTTP dumps as proof of an exploit natively onto the report.
- **AI/ML Engines** guarantee the test suite is adaptive. While static test cases catch known bugs, the AI payload generator dynamically creates new permutations of attacks. The machine learning model then looks for subtle timing differences or response structures indicating a successful, hidden exploit.

Overall, the implementation acts as a complete, modern DevSecOps solution for securing enterprise financial APIs aggressively yet predictably.

## 5. Setup Guide

### Prerequisites

- Python 3.9 or higher
- pip package manager
- 10-15 minutes for complete setup

### Step-by-Step Installation

#### Step 1: Project Setup

```bash
# Extract the project
cd fintech-security-framework

# Create virtual environment
python -m venv venv

# Activate virtual environment
source venv/bin/activate          # Mac/Linux
venv\Scripts\activate             # Windows

# Verify activation
python --version  # Should show Python 3.9+
```

#### Step 2: Install Dependencies

```bash
# Install all required packages
pip install -r requirements.txt

# Verify installation
pip list | grep behave  # Should show behave 1.2.6
```

#### Step 3: Environment Configuration

```bash
# Create environment file
cp .env.example .env

# Edit .env file
# Add your OpenAI API key (required for Phase 3)
# OPENAI_API_KEY=sk-your-key-here
```

**Get OpenAI API Key:**

1. Visit <https://platform.openai.com/api-keys>
2. Create new API key
3. Copy to .env file

#### Step 4: Start Target Application

**Terminal 1 (Keep running):**

```bash
cd apps/fake_bank_api
uvicorn main:app --reload --port 8000
```

**Verify it's running:**

- Open browser: <http://localhost:8000/docs>
- Should see Swagger API documentation

#### Step 5: Run Phase 1 and 2 (No AI/ML required)

**Terminal 2:**

```bash
# Make sure you're in project root
cd fintech-security-framework

# Activate venv if not already
source venv/bin/activate  # or venv\Scripts\activate on Windows

# Run tests
python scripts/run_tests.py --tags @phase1,@phase2
```

**Expected Output:**

- Tests run for 10-20 seconds
- Terminal shows vulnerabilities found
- Reports generated in `reports/` folder

#### Step 6: View Results

**Option A - Allure Dashboard:**

```bash
allure serve reports/allure-results/
```

**Option B - HTML Report:**

```bash
# Generate standalone report
python scripts/run_tests.py --html-only

# Open in browser
# Mac: open reports/allure-report/security_findings_*.html
# Windows: start reports/allure-report/security_findings_*.html
```

**Option C - Database:**

```bash
sqlite3 data/database/findings.db "SELECT vuln_type, severity, payload FROM vulnerabilities;"
```

## 6. Phase 3 Setup (Optional - AI Payloads)

### Requirements

- OpenAI API key in .env file
- API credits available

### Setup

```bash
# Test AI generator
python src/ai_engine/payload_generator.py SQL_INJECTION --count 20

# Should generate 20 SQL injection payloads
# Payloads cached in: src/ai_engine/payload_cache/
```

### Run Phase 3 Tests

```bash
python scripts/run_tests.py --tags @phase3
```

**Cost:** ~$0.05 for 500 payloads (cached after first run)

## 7. Phase 4 Setup (Optional - ML Detection)

### Step 1: Collect Baseline Data

```bash
# Make sure fake bank is running
python src/ml_engine/model_trainer.py --collect 500
```

This will:

- Fire 500 legitimate API requests
- Save responses to `data/baseline/baseline_responses.json`
- Takes ~2 minutes

### Step 2: Train ML Model

```bash
python src/ml_engine/model_trainer.py --train
```

This will:

- Load 500 baseline responses
- Extract numeric features
- Train Isolation Forest
- Save model to `ml_engine/saved_models/`

### Step 3: Run Phase 4 Tests

```bash
python scripts/run_tests.py --tags @phase4
```

## 8. Complete 4-Phase Run

```bash
# Run everything at once
python scripts/run_tests.py
```

**This runs:**

- Phase 1: Basic API security tests
- Phase 2: Generate Allure reports
- Phase 3: AI-generated payloads (if API key configured)
- Phase 4: ML anomaly detection (if model trained)

### Running Specific Phases

```bash
# Phase 1 and 2 only (no AI/ML)
python scripts/run_tests.py --tags @phase1,@phase2

# Phase 3 (AI payloads)
python scripts/run_tests.py --tags @phase3

# Phase 4 (ML detection)
python scripts/run_tests.py --tags @phase4

# Critical vulnerabilities only
python scripts/run_tests.py --tags @critical
```

### Verification Checklist

After setup, verify:

- [ ] Virtual environment activated
- [ ] All dependencies installed
- [ ] Fake bank running
- [ ] `.env` file created (optional for Phase 3)
- [ ] Tests run successfully
- [ ] Reports generated
- [ ] Database has entries

## 9. Troubleshooting

### Issue: "Cannot reach target app"

**Solution:**

```bash
# In Terminal 1, restart fake bank
cd apps/fake_bank_api
uvicorn main:app --reload --port 8000
```

### Issue: "AI engine not available"

**Check:**

```bash
# Verify API key is set
cat .env | grep OPENAI_API_KEY
```

**Workaround:**

```bash
# Skip Phase 3
python scripts/run_tests.py --tags @phase1,@phase2,@phase4
```

### Issue: "ML model not trained"

**Solution:**

```bash
# Train the model
python src/ml_engine/model_trainer.py --collect 500 --train
```

**Workaround:**

```bash
# Skip Phase 4
python scripts/run_tests.py --tags @phase1,@phase2,@phase3
```

### Issue: "Module not found"

**Solution:**

```bash
# Reinstall dependencies
pip install -r requirements.txt
```

## 10. Daily Usage Workflow

**After initial setup, daily usage is simple:**

```bash
# Terminal 1
cd apps/fake_bank_api
uvicorn main:app --reload --port 8000

# Terminal 2
cd fintech-security-framework
source venv/bin/activate
python scripts/run_tests.py
```

**That's it!** Reports open automatically in browser.

## 11. Project Reference

### Configuration

All settings in `config/config.yaml`:

- Target applications
- Storage paths
- AI model settings
- ML parameters

### Dependencies

See `requirements.txt` for complete list.

Core dependencies:

- behave 1.2.6
- fastapi 0.111.0
- openai 1.35.0
- scikit-learn 1.5.0
- allure-behave 2.13.2

### Next Steps

1. Review generated reports
2. Examine `data/database/findings.db` for detailed findings
3. Study step definitions in `steps/` to understand detection logic
4. Customize `config/config.yaml` for your needs
5. Add new test scenarios in `features/`

### Support

- Check `tests/features/*.feature` files for test scenarios
- Review `tests/features/steps/*.py` for detection logic
- Examine `config/config.yaml` for configuration options

### License

Educational and portfolio use.

### Author

Created as a professional security testing framework demonstration.

<!-- cSpell:ignore Fintech fintech venv uvicorn IDOR fastapi scikit pentesting -->
