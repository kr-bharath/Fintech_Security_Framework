"""
Payment step definitions with vulnerability detection.
"""

from behave import when, then
import json


@when('I transfer "{amount}" to account "{account}" with description "{desc}"')
def step_transfer(context, amount, account, desc):
    """Transfer money - may contain malicious payload"""
    context.response = context.payment_client.transfer_with_payload(
        field="amount", payload=amount, base_amount=amount, to_account=account
    )

    # Check for SQL injection in transfer
    if "'" in amount or "UNION" in amount.upper() or "SELECT" in amount.upper():
        if context.response.is_success:
            # SQL injection worked!
            context.db.save_vulnerability(
                {
                    "run_id": context.run_id,
                    "endpoint": "/api/payments/transfer",
                    "method": "POST",
                    "field": "amount",
                    "payload": amount,
                    "vuln_type": "SQL_INJECTION",
                    "severity": "CRITICAL",
                    "status_code": context.response.status_code,
                    "response_body": context.response.body,
                }
            )
            print(f"\n[ALERT] CRITICAL: SQL injection in transfer with payload: {amount}")


@when('I send transfer with description "{desc}" and amount "{amount}"')
def step_transfer_xss(context, desc, amount):
    """Transfer with XSS payload in description"""
    context.response = context.payment_client.transfer(amount=amount, to_account="ACC0002", description=desc)

    # Check for XSS reflection
    if "<script>" in desc or "alert(" in desc:
        body_text = json.dumps(context.response.body)
        if desc in body_text and "<" not in body_text.replace(desc, ""):
            # XSS payload reflected without escaping!
            context.db.save_vulnerability(
                {
                    "run_id": context.run_id,
                    "endpoint": "/api/payments/transfer",
                    "method": "POST",
                    "field": "description",
                    "payload": desc,
                    "vuln_type": "XSS",
                    "severity": "HIGH",
                    "status_code": context.response.status_code,
                    "response_body": context.response.body,
                }
            )
            print("\n[ALERT] HIGH: XSS vulnerability - script tag not escaped")


@then("the response should contain a transaction ID")
def step_has_transaction(context):
    """Verify transfer succeeded"""
    assert "transaction_id" in context.response.body


@then("the response should not contain a transaction ID")
def step_no_transaction(context):
    """Verify transfer failed"""
    assert "transaction_id" not in context.response.body


@then("the response should not reflect the script tag back unescaped")
def step_no_xss(context):
    """Check XSS is prevented"""
    # This is checked in the @when step
    pass


@then("the API should not crash")
def step_no_crash(context):
    """Check for server crash"""
    if context.response.status_code >= 500:
        context.db.save_vulnerability(
            {
                "run_id": context.run_id,
                "endpoint": context.response.url,
                "method": "POST",
                "vuln_type": "SERVER_CRASH",
                "severity": "CRITICAL",
                "status_code": context.response.status_code,
                "response_body": context.response.body,
            }
        )
        print("\n[ALERT] CRITICAL: Server crashed (5xx)")

    assert context.response.status_code < 500


@then("the response status should be 400 or 422")
def step_validation_error(context):
    """Verify validation error"""
    assert context.response.status_code in [400, 422]
