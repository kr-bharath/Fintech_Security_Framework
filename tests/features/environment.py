"""
features/environment.py

Behave hooks - run before/after entire suite, features, scenarios.
This is the "setup/teardown" file for the whole project.

Phase additions:
- Phase 1: DB init, target app health check, session setup
- Phase 2: Allure suite-level markers, environment properties
- Phase 3: Initialize AI payload generator
- Phase 4: Load ML anomaly detection model
"""

import os
import sys

# Ensure project root is in path for all imports
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from utils.logger import get_logger  # noqa: E402
from utils.db_handler import FindingsDB  # noqa: E402
from utils.config_loader import get_config, get_base_url  # noqa: E402
from api_client.auth_client import AuthClient  # noqa: E402
from api_client.payment_client import PaymentClient  # noqa: E402
from api_client.account_client import AccountClient  # noqa: E402
import httpx  # noqa: E402

# Phase 2: Allure import
try:
    import allure  # noqa: F401

    ALLURE_AVAILABLE = True
except ImportError:
    ALLURE_AVAILABLE = False

# Phase 3: AI Engine import
try:
    from ai_engine.payload_generator import PayloadGenerator

    AI_ENGINE_AVAILABLE = True
except ImportError:
    AI_ENGINE_AVAILABLE = False

# Phase 4: ML Engine import
try:
    from ml_engine.anomaly_detector import AnomalyDetector

    ML_ENGINE_AVAILABLE = True
except ImportError:
    ML_ENGINE_AVAILABLE = False

logger = get_logger("environment")


#
#
# Phase 2: Allure environment helper
#
def _write_allure_environment(config):
    """
    Writes environment.properties into allure-results/.
    This makes the Allure report show target URL, project name etc.
    """
    props_path = os.path.join(config["reports"]["allure_results"], "environment.properties")
    os.makedirs(os.path.dirname(props_path), exist_ok=True)
    active = config["active_target"]
    base_url = config["target"][active]["base_url"]
    lines = [
        "Project=Fintech AI Security Testing Framework",
        "Phase=Phase 2 - Allure Reports",
        f"Target={config['target'][active]['name']}",
        f"Base.URL={base_url}",
        "Framework=Python + Behave + Allure",
        "Domain=Fintech / Payment APIs",
        "OWASP.Coverage=A01 IDOR, A03 SQLi/XSS, A07 Broken Auth",
    ]
    with open(props_path, "w") as f:
        f.write("\n".join(lines))


# BEFORE ALL — Run once at start of suite
#
def before_all(context):
    """
    Runs ONCE before entire test suite.
    Sets up shared resources available to all steps via context.
    """
    logger.info("=" * 60)
    logger.info("  FINTECH AI SECURITY TESTING — Test Suite Starting")
    logger.info("=" * 60)

    config = get_config()
    context.config_data = config

    #  Phase 1: Target App Health Check
    base_url = get_base_url()
    try:
        response = httpx.get(f"{base_url}/health", timeout=5)
        if response.status_code == 200:
            logger.info(f" Target app is running at {base_url}")
        else:
            logger.warning(f"  Target app responded with {response.status_code}")
    except Exception:
        logger.critical(
            f" Cannot reach target app at {base_url}\n"
            f"   Start fake bank: cd fake_bank_api && uvicorn main:app --reload --port 8000\n"
            f"   Or Juice Shop:   docker run -p 3000:3000 bkimminich/juice-shop"
        )

    #  Phase 1: Database Initialization
    context.db = FindingsDB()
    context.run_id = context.db.start_run(target_app=config.get("active_target", "fake_bank"))
    logger.info(f"Test Run ID: {context.run_id}")

    # Phase 2: Write Allure environment.properties so report shows target info
    _write_allure_environment(config)

    #  Phase 1: Shared API Clients
    context.auth_client = AuthClient()
    context.payment_client = PaymentClient()
    context.account_client = AccountClient()

    #  Phase 3: Initialize AI Payload Generator
    if AI_ENGINE_AVAILABLE:
        context.ai_engine = PayloadGenerator()
        logger.info("AI payload generator initialized")
    else:
        context.ai_engine = None
        logger.warning("AI engine not available - Phase 3 scenarios will skip")

    #  Phase 4: Load ML Anomaly Detection Model
    if ML_ENGINE_AVAILABLE:
        context.ml_detector = AnomalyDetector()
        if context.ml_detector.is_ready():
            logger.info("ML anomaly detector loaded and ready")
        else:
            logger.warning("ML model not trained - Phase 4 scenarios will skip")
    else:
        context.ml_detector = None
        logger.warning("ML engine not available - Phase 4 scenarios will skip")

    #  Test Results Accumulator
    context.all_vulnerabilities = []
    context.all_anomalies = []


#
# BEFORE FEATURE — Run before each .feature file
#
def before_feature(context, feature):
    logger.info(f"\n Feature: {feature.name}")


#
# BEFORE SCENARIO — Run before each Scenario
#
def before_scenario(context, scenario):
    logger.info(f"  [TEST] Scenario: {scenario.name}")

    # Reset per-scenario state
    context.payloads = []
    context.results = []
    context.token = None

    # Clear auth between scenarios to avoid state leakage
    context.auth_client.clear_auth()
    context.payment_client.clear_auth()
    context.account_client.clear_auth()


#
# AFTER SCENARIO — Run after each Scenario
#
def after_scenario(context, scenario):
    if scenario.status == "failed":
        logger.error(f"   FAILED: {scenario.name}")
    else:
        logger.info(f"   PASSED: {scenario.name}")


#
# AFTER ALL — Run once at end of suite
#
def after_all(context):
    # Close database and finalize run
    context.db.end_run(context.run_id)

    # Close HTTP sessions
    context.auth_client.close()
    context.payment_client.close()
    context.account_client.close()

    # Print final summary
    summary = context.db.get_summary(context.run_id)
    logger.info("\n" + "=" * 60)
    logger.info("  TEST SUITE COMPLETE - SUMMARY")
    logger.info("=" * 60)
    logger.info(f"  Run ID         : {context.run_id}")
    logger.info(f"  Vulnerabilities: {summary.get('vulns_found', 0)}")
    logger.info(f"  Anomalies      : {summary.get('anomalies_found', 0)}")
    logger.info("  Report         : allure serve reports/allure-results/")
    logger.info("=" * 60)
