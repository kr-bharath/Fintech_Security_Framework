#!/usr/bin/env python3
"""
run_tests.py

Phase 2: Master test runner script.
Runs Behave with Allure formatter and generates both:
  1. Allure interactive dashboard
  2. Standalone HTML summary report

Usage:
    python run_tests.py                        # Run all phases
    python run_tests.py --tags @phase1         # Phase 1 only
    python run_tests.py --tags @phase2         # Phase 2 only
    python run_tests.py --tags @critical       # Critical severity only
    python run_tests.py --tags @sql_injection  # Specific vuln type
    python run_tests.py --html-only            # Just generate HTML report from last run
    python run_tests.py --no-allure            # Run tests without Allure (plain terminal output)
"""

import os
import sys
import subprocess
import argparse
import shutil
from datetime import datetime

# Set project root and add to path
PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(PROJECT_ROOT, "src"))

from utils.logger import get_logger  # noqa: E402
from utils.config_loader import get_config  # noqa: E402
from utils.report_builder import generate_html_summary  # noqa: E402

logger = get_logger("run_tests")


def check_target_running(base_url: str) -> bool:
    """Check if the fake bank API is running before starting tests."""
    try:
        import httpx

        r = httpx.get(f"{base_url}/health", timeout=5)
        return r.status_code == 200
    except Exception:
        return False


def check_allure_installed() -> bool:
    """Check if allure CLI is installed."""
    return shutil.which("allure") is not None


def run_with_allure(tags: str, allure_results_dir: str) -> int:
    """Run Behave with Allure formatter. Returns exit code."""
    tag_arg = f"--tags={tags}" if tags else ""

    cmd = [
        sys.executable,
        "-m",
        "behave",
        "tests/features/",
        "-f",
        "allure_behave.formatter:AllureFormatter",
        "-o",
        allure_results_dir,
        "--no-capture",  # show print output
    ]
    if tag_arg:
        cmd.append(tag_arg)

    # Also add pretty format for terminal output
    cmd += ["-f", "pretty"]

    logger.info(f"Running: {' '.join(cmd)}")
    result = subprocess.run(cmd, cwd=PROJECT_ROOT)
    return result.returncode


def run_plain(tags: str) -> int:
    """Run Behave with plain pretty output only (no Allure). Returns exit code."""
    cmd = [sys.executable, "-m", "behave", "tests/features/", "-f", "pretty"]
    if tags:
        cmd.append(f"--tags={tags}")

    result = subprocess.run(cmd, cwd=PROJECT_ROOT)
    return result.returncode


def run_with_html_report(tags: str) -> int:
    """Run Behave and generate native Behave HTML report."""
    html_path = "reports/behave-report.html"
    os.makedirs("reports", exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "behave",
        "tests/features/",
        "-f",
        "html",
        "-o",
        html_path,
        "-f",
        "pretty",  # also show in terminal
    ]
    if tags:
        cmd.append(f"--tags={tags}")

    result = subprocess.run(cmd, cwd=PROJECT_ROOT)
    return result.returncode, html_path


def serve_allure_report(allure_results_dir: str):
    """Open Allure dashboard in browser."""
    logger.info("Opening Allure dashboard...")
    subprocess.Popen(["allure", "serve", allure_results_dir])


def main():
    parser = argparse.ArgumentParser(description="Fintech AI Security Testing - Test Runner")
    parser.add_argument("--tags", default="@phase1,@phase2", help="Behave tags to run (default: @phase1,@phase2)")
    parser.add_argument("--no-allure", action="store_true", help="Run without Allure formatter")
    parser.add_argument("--html-only", action="store_true", help="Generate HTML report from latest DB run only")
    parser.add_argument("--no-serve", action="store_true", help="Don't auto-open Allure dashboard after tests")
    args = parser.parse_args()

    config = get_config()
    base_url = config["target"][config["active_target"]]["base_url"]
    allure_results = config["reports"]["allure_results"]

    print("\n" + "=" * 60)
    print("  FINTECH AI SECURITY TESTING FRAMEWORK")
    print("  Phase 2 — Allure Reports")
    print("=" * 60)

    # Clean old Allure results to keep reporting dynamic
    logger.info("Cleaning previous Allure results...")
    shutil.rmtree(allure_results, ignore_errors=True)
    os.makedirs(allure_results, exist_ok=True)

    # HTML only mode
    if args.html_only:
        logger.info("Generating HTML report from latest database run...")
        path = generate_html_summary()
        if path:
            print(f"\n  HTML Report: {os.path.abspath(path)}")
        return

    # Check target app is running
    if not check_target_running(base_url):
        print(f"\n  ERROR: Target API not running at {base_url}")
        print("  Start it with:")
        print("    cd fake_bank_api && uvicorn main:app --reload --port 8000")
        print("  Then re-run this script.\n")
        sys.exit(1)

    print(f"\n  Target:    {base_url} [RUNNING]")
    print(f"  Tags:      {args.tags}")
    print(f"  Allure:    {'DISABLED' if args.no_allure else 'ENABLED'}")

    # Clean previous allure results for fresh run
    if not args.no_allure and os.path.exists(allure_results):
        import glob

        for f in glob.glob(os.path.join(allure_results, "*.json")):
            os.remove(f)
        logger.info("Cleared previous Allure results")

    os.makedirs(allure_results, exist_ok=True)

    print("\n" + "-" * 60)
    start_time = datetime.now()

    # Run tests
    if args.no_allure:
        exit_code = run_plain(args.tags)
    else:
        exit_code = run_with_allure(args.tags, allure_results)

    elapsed = (datetime.now() - start_time).seconds

    # Generate HTML summary report from DB
    print("\n" + "-" * 60)
    html_path = generate_html_summary()

    # Print summary
    print("\n" + "=" * 60)
    print("  TEST RUN COMPLETE")
    print("=" * 60)
    print(f"  Duration:  {elapsed}s")
    print(f"  Status:    {'PASSED' if exit_code == 0 else 'FAILED (vulnerabilities found)'}")

    if html_path:
        print(f"\n  HTML Report:   {os.path.abspath(html_path)}")
        print(f"  Open with:     open {html_path}   (Mac)")
        print(f"                 start {html_path}  (Windows)")

    if not args.no_allure:
        if check_allure_installed():
            print(f"\n  Allure Results: {allure_results}/")
            if not args.no_serve:
                print("  Opening Allure dashboard...")
                serve_allure_report(allure_results)
            else:
                print(f"  Run manually:   allure serve {allure_results}")
        else:
            print("\n  Allure CLI not installed.")
            print("  Install with: npm install -g allure-commandline")
            print(f"  Then run:     allure serve {allure_results}")

    print("=" * 60 + "\n")


if __name__ == "__main__":
    main()
