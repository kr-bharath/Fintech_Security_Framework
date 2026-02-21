# features/payments/transfer_api_fuzzing.feature
# -------------------------------------------------------------
# PHASE 1 — Payment Transfer API Tests
# Phase 3 will replace static Examples with AI-generated payloads.
# -------------------------------------------------------------

Feature: Payment Transfer API Security Testing
  As a security tester
  I want to fuzz the payment transfer endpoint
  So that financial transaction vulnerabilities are discovered

  Background:
    Given the fake bank API is running
    And I am authenticated as "user@fakebank.com" with password "password123"

  # -- Phase 1: Valid transfer (baseline) ------------------
  @phase1 @smoke
  Scenario: Valid transfer succeeds
    When I transfer "500" to account "ACC0002" with description "Test payment"
    Then the response status should be 200
    And the response should contain a transaction ID

  # -- Phase 1: SQL injection on amount field ---------------
  @phase1 @sql_injection @critical
  Scenario Outline: SQL injection on transfer amount field
    When I transfer "<payload>" to account "ACC0002" with description "test"
    Then the API should not crash with a 500 error
    And the response should not contain SQL error messages
    And the transaction should be rejected with an error status

    Examples:
      | payload                  |
      | ' OR '1'='1              |
      | 100; DROP TABLE users;-- |
      | 100 UNION SELECT 1,2,3   |
      | ' OR 1=1--               |
      | 1'; SELECT * FROM users  |

  # -- Phase 1: Input validation ----------------------------
  @phase1 @validation @high
  Scenario Outline: Transfer amount field should reject invalid values
    When I transfer "<amount>" to account "ACC0002" with description "test"
    Then the response status should be 400 or 422
    And the response should not contain a transaction ID

    Examples:
      | amount     |
      | -100       |
      | 0          |
      | abc        |
      | 99999999   |
      | null       |

  # -- Phase 1: XSS in description field -------------------
  @phase1 @xss @high
  Scenario Outline: XSS payloads in transfer description field
    When I send transfer with description "<xss_payload>" and amount "100"
    Then the response should not reflect the script tag back unescaped
    And the API should not crash

    Examples:
      | xss_payload                              |
      | <script>alert('xss')</script>            |
      | <img src=x onerror=alert('xss')>         |
      | javascript:alert('xss')                  |
      | "><script>alert(document.cookie)</script> |

  # -- Phase 1: Buffer overflow -----------------------------
  @phase1 @buffer_overflow @high
  Scenario: Transfer reference field should handle 10000 character input
    When I send a transfer with reference field containing 10000 characters
    Then the API should not crash with a 500 error
    And the response time should be under 3000 milliseconds

  # -- Phase 3 hook (placeholder) ---------------------------
  @phase3 @sql_injection @critical
  Scenario: AI-generated SQL injection payloads on transfer endpoint
    Given the AI payload generator is initialized
    When I generate 20 SQL injection payloads for the "amount" field
    And I fire each payload at the transfer endpoint
    Then no payload should cause a 500 server error
    And all vulnerabilities found should be logged with severity CRITICAL
