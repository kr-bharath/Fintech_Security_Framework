# features/payments/payment_anomaly_detection.feature
# -------------------------------------------------------------
# PHASE 2 — Allure Report Verification + Enhanced Payment Tests
# These scenarios are specifically designed to produce rich
# Allure report output — attachments, severity labels, steps.
# Phase 4 will add the real ML anomaly detection layer here.
# -------------------------------------------------------------

Feature: Payment API Security - Enhanced Reporting
  As a security tester
  I want all test findings to be captured in Allure reports
  So that vulnerabilities are documented with full evidence

  Background:
    Given the fake bank API is running
    And I am authenticated as "user@fakebank.com" with password "password123"

  # -- Phase 2: Verify Allure captures each vulnerability type --

  @phase2 @sql_injection @critical @allure.label.severity:critical
  Scenario: SQL injection on amount field is captured with evidence in Allure
    When I transfer "' OR '1'='1" to account "ACC0002" with description "test"
    Then the API should not crash with a 500 error
    And the response should not contain SQL error messages
    And all vulnerabilities found should be logged with severity CRITICAL

  @phase2 @sql_injection @critical @allure.label.severity:critical
  Scenario: SQL injection via UNION SELECT on amount field
    When I transfer "100 UNION SELECT 1,2,3,4,5--" to account "ACC0002" with description "test"
    Then the API should not crash with a 500 error
    And the response should not contain SQL error messages

  @phase2 @xss @high @allure.label.severity:major
  Scenario: XSS payload in transfer description captured in report
    When I send transfer with description "<script>alert('xss')</script>" and amount "100"
    Then the response should not reflect the script tag back unescaped
    And the API should not crash

  @phase2 @buffer_overflow @high @allure.label.severity:major
  Scenario: Buffer overflow on transfer amount field
    When I send a transfer with reference field containing 10000 characters
    Then the API should not crash with a 500 error
    And the response time should be under 3000 milliseconds

  @phase2 @validation @medium @allure.label.severity:minor
  Scenario Outline: Negative and zero amounts should be rejected
    When I transfer "<amount>" to account "ACC0002" with description "boundary test"
    Then the response status should be 400 or 422

    Examples:
      | amount  |
      | -500    |
      | 0       |
      | -0.01   |

  # -- Phase 4 placeholder: ML anomaly detection ----------------
  @phase4 @anomaly @allure.label.severity:critical
  Scenario: ML anomaly detection on payment API responses
    Given the AI payload generator is initialized
    When I generate 20 SQL injection payloads for the "amount" field
    And I fire each payload at the transfer endpoint
    Then all vulnerabilities found should be logged with severity CRITICAL
