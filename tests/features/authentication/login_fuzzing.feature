# features/authentication/login_fuzzing.feature
# -------------------------------------------------------------
# PHASE 1 — Authentication API Tests
# Tests login with valid credentials and basic static payloads.
# Phase 3 will add AI-generated payloads on top of these.
# -------------------------------------------------------------

Feature: Authentication API Security Testing
  As a security tester
  I want to test the authentication endpoints
  So that login vulnerabilities are discovered before they are exploited

  # -- Phase 1: Connectivity and valid login ---------------
  @phase1 @smoke @allure.label.severity:normal
  Scenario: Valid login returns JWT token
    Given the fake bank API is running
    When I login with email "user@fakebank.com" and password "password123"
    Then the response status should be 200
    And the response should contain a JWT token
    And the token should be stored for subsequent requests

  @phase1 @smoke
  Scenario: Invalid credentials return 401
    Given the fake bank API is running
    When I login with email "user@fakebank.com" and password "wrongpassword"
    Then the response status should be 401
    And the response should not contain a JWT token

  # -- Phase 1: Static SQL injection payloads --------------
  @phase1 @sql_injection @critical @allure.label.severity:critical
  Scenario Outline: SQL injection bypass on login email field
    Given the fake bank API is running
    When I login with email "<payload>" and password "anything"
    Then the response should not return a successful login
    And the response should not contain a JWT token
    And if status is 500 it should be logged as a critical vulnerability

    Examples:
      | payload                        |
      | ' OR '1'='1                    |
      | ' OR '1'='1'--                 |
      | admin'--                       |
      | ' OR 1=1--                     |
      | '; DROP TABLE users;--         |
      | ' UNION SELECT * FROM users--  |

  @phase1 @sql_injection @critical @allure.label.severity:critical
  Scenario: SQL error should not be visible in login response
    Given the fake bank API is running
    When I login with email "' OR '1'='1" and password "test"
    Then the response should not contain SQL error messages
    And the response should not contain stack traces

  @phase1 @auth_bypass @critical @allure.label.severity:critical
  Scenario: Login endpoint should reject empty credentials
    Given the fake bank API is running
    When I login with email "" and password ""
    Then the response status should be 401 or 422
    And the response should not contain a JWT token

  @phase1 @buffer_overflow @high @allure.label.severity:major
  Scenario: Login endpoint should handle extremely long inputs
    Given the fake bank API is running
    When I login with an email field containing 5000 characters
    Then the API should not crash with a 500 error
    And response time should be under 3000 milliseconds
