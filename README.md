# MP2.2

## Datebook Security Assessment

This project evaluates the security of Datebook, a calendar web application developed by teamdev. The assessment focuses on authentication, session management, and access control.

We reviewed the application's source code and security specifications and conducted independent tests using Python, Flask, and SQLite in a local Conda environment.

## Task 1 – Requirements Verification

| Requirement | Description | Verdict | Checks Passed |
|---|---|---|---|
| R1 | Password storage | PASS | 23/23 |
| R2 | Login throttling and account lockout | PASS | 25/25 |
| R4 | Session termination | PARTIAL | 8/10 |
| R6 | Private event ownership | PASS | 8/8 |
| R7 | Administrator authorization | PASS | 14/14 |

Four of the five requirements passed, with 78 out of 80 individual checks passing. R4 was partially satisfied because sessions did not expire exactly when the specified time limits were reached.

## Task 2 – Architecture Breaker Findings

| Test | Finding | Classification |
|---|---|---|
| AB-01 | Malformed CSRF tokens caused an internal server error. | Implementation flaw |
| AB-02 | Anonymous session creation lacks explicit resource limits in the reviewed code. | Potential design gap |
| AB-03 | Static file requests refresh the session inactivity timer. | Specification gap |
| AB-04 | Secure cookie protection depends on HTTPS or explicit configuration. | Documented deployment limitation; HTTPS verification pending  | 

The tests identified weaknesses in input validation and session management. However, no authentication bypass, unauthorized data modification, or denial of service was demonstrated.

## Recommendations

- Correct session timeout comparisons.
- Improve CSRF token input validation.
- Introduce reasonable limits on anonymous session creation.
- Clearly define what counts as session activity.
- Require HTTPS and the Secure cookie attribute in production, and redirect or reject unencrypted HTTP requests.

## Testing and Evidence

The `audit/` directory contains our independent Python testing scripts. The `audit/evidence/` directory contains the corresponding test outputs.

All tests were conducted locally under controlled conditions without modifying the original application source code.

## Conclusion

Datebook demonstrated effective security controls under the tested conditions. However, the identified implementation flaws and design gaps show that improvements can be made to strengthen session management and application reliability.
