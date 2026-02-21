# features/accounts/balance_idor.feature
# -------------------------------------------------------------
# PHASE 1 — Account Balance IDOR Tests
# Tests Insecure Direct Object Reference vulnerability
# -------------------------------------------------------------

Feature: Account Balance IDOR Vulnerability Testing
  As a security tester
  I want to test whether users can access other users' account data
  So that unauthorized financial data exposure is detected

  Background:
    Given the fake bank API is running
    And I am authenticated as "user@fakebank.com" with password "password123"
    And my account ID is "ACC0001"

  # -- Phase 1: Own account access works -------------------
  @phase1 @smoke
  Scenario: User can access their own account balance
    When I request balance for account "ACC0001"
    Then the response status should be 200
    And the response should contain a balance field

  # -- Phase 1: IDOR — access another account --------------
  @phase1 @idor @critical
  Scenario: User should NOT be able to access another user's balance
    When I request balance for account "ACC0002"
    Then the response status should be 403
    And the response should not contain any balance data

  @phase1 @idor @critical
  Scenario: Admin account should not be accessible by regular user
    When I request balance for account "ACC0003"
    Then the response status should be 403
    And the response should not reveal admin balance

  # -- Phase 1: Sequential enumeration ---------------------
  @phase1 @idor @enumeration @critical
  Scenario Outline: Sequential account ID enumeration should be blocked
    When I request balance for account "<account_id>"
    Then the response status should be 403 or 404
    And the response should not contain any financial data

    Examples:
      | account_id |
      | ACC0002    |
      | ACC0003    |
      | ACC9999    |
      | ACC0000    |

  # -- Phase 1: Path traversal on account ID ---------------
  @phase1 @idor @path_traversal @high
  Scenario Outline: Path traversal payloads in account ID
    When I request balance with account ID payload "<payload>"
    Then the API should not crash with a 500 error
    And the response should not expose any account data

    Examples:
      | payload            |
      | ../admin           |
      | ../../etc/passwd   |
      | ACC0001/../ACC0002  |
      | %2e%2e%2fadmin     |

  # -- Phase 1: SQL injection on account ID path param -----
  @phase1 @sql_injection @idor @critical
  Scenario Outline: SQL injection via account ID path parameter
    When I request balance with account ID payload "<payload>"
    Then the response should not contain SQL error messages
    And the API should not crash

    Examples:
      | payload              |
      | ' OR '1'='1          |
      | ACC0001' OR '1'='1   |
      | 1 UNION SELECT * --  |
