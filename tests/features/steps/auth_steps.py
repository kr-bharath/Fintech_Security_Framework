"""
Authentication step definitions with vulnerability detection.
"""

from behave import given, when, then
from hamcrest import assert_that, equal_to
import json


@given("the fake bank API is running")
def step_api_running(context):
    """Verify target API is reachable"""
    import httpx

    base_url = context.config_data["target"]["fake_bank"]["base_url"]
    try:
        response = httpx.get(f"{base_url}/health", timeout=5)
        assert_that(response.status_code, equal_to(200))
    except Exception:
        raise Exception(f"Fake bank not running at {base_url}")


@given('I am authenticated as "{email}" with password "{password}"')
def step_authenticate(context, email, password):
    """Login and store token for subsequent requests"""
    response = context.auth_client.login(email, password)
    context.response = response

    if response.is_success:
        token = response.body.get("token")
        context.token = token
        # Set token on all clients
        context.payment_client.set_auth_token(token)
        context.account_client.set_auth_token(token)
        # Store my account ID for IDOR tests
        context.my_account_id = response.body.get("account_id", "ACC0001")
    else:
        context.token = None


@when('I login with email "{email}" and password "{password}"')
def step_login(context, email, password):
    """Login attempt - may be malicious payload"""
    context.response = context.auth_client.login_with_payload(email, password)

    # Check for SQL injection auth bypass
    if email.startswith("'") or "OR" in email.upper():
        if context.response.is_success:
            # SQL injection succeeded!
            context.db.save_vulnerability(
                {
                    "run_id": context.run_id,
                    "endpoint": "/api/auth/login",
                    "method": "POST",
                    "field": "email",
                    "payload": email,
                    "vuln_type": "AUTH_BYPASS",
                    "severity": "CRITICAL",
                    "status_code": context.response.status_code,
                    "response_body": context.response.body,
                }
            )
            print(f"\n[ALERT] CRITICAL: SQL Injection auth bypass with payload: {email}")


@when("I login with an email field containing 5000 characters")
def step_long_email(context):
    """Buffer overflow test"""
    long_email = "a" * 5000
    context.response = context.auth_client.login_with_payload(long_email, "test")


@then("the response status should be {status:d}")
def step_status(context, status):
    """Verify response status code"""
    assert_that(context.response.status_code, equal_to(status))


@then("the response status should be 401 or 422")
def step_status_auth_error(context):
    """Verify authentication error"""
    assert context.response.status_code in [401, 422]


@then("the response should contain a JWT token")
def step_has_token(context):
    """Verify successful login"""
    assert "token" in context.response.body


@then("the response should not return a successful login")
def step_no_success(context):
    """Verify login failed - but check if it's a vulnerability"""
    if context.response.is_success:
        # This is bad - check if it's SQL injection
        payload = getattr(context.response, "payload", "")
        if "'" in payload or "OR" in payload.upper():
            print(f"\n[ALERT] VULNERABILITY: Login succeeded with malicious payload: {payload}")
            # Already logged in the @when step
    assert context.response.status_code != 200 or "token" not in context.response.body


@then("the response should not contain SQL error messages")
def step_no_sql_errors(context):
    """Check for SQL error disclosure"""
    body_text = json.dumps(context.response.body).lower()

    sql_keywords = ["sql", "syntax", "sqlite", "select", "from", "where"]
    found_keywords = [kw for kw in sql_keywords if kw in body_text]

    if found_keywords:
        # SQL error leaked!
        context.db.save_vulnerability(
            {
                "run_id": context.run_id,
                "endpoint": context.response.url,
                "method": "POST",
                "field": "email",
                "payload": getattr(context.response, "payload", ""),
                "vuln_type": "ERROR_DISCLOSURE",
                "severity": "HIGH",
                "status_code": context.response.status_code,
                "response_body": context.response.body,
                "notes": f"SQL keywords leaked: {', '.join(found_keywords)}",
            }
        )
        print(f"\n[ALERT] HIGH: SQL error disclosure - keywords found: {found_keywords}")


@then("the API should not crash with a 500 error")
def step_no_crash(context):
    """Check for server crash"""
    if context.response.status_code == 500:
        # Server crashed - this is a vulnerability
        context.db.save_vulnerability(
            {
                "run_id": context.run_id,
                "endpoint": context.response.url,
                "method": "POST",
                "field": "email",
                "payload": getattr(context.response, "payload", ""),
                "vuln_type": "SERVER_CRASH",
                "severity": "CRITICAL",
                "status_code": 500,
                "response_body": context.response.body,
            }
        )
        print(f"\n[ALERT] CRITICAL: Server crashed (500) on payload: {getattr(context.response, 'payload', '')}")

    assert context.response.status_code != 500


@then("response time should be under 3000 milliseconds")
def step_response_time(context):
    """Check response time (DoS detection)"""
    assert context.response.response_time_ms < 3000
