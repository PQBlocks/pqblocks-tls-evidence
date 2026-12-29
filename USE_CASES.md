# Integration examples

## Track a hybrid rollout

Record one observation when a successful local connection completes. Keep provider configuration in a separate inventory. Count hybrid, standalone ML-KEM, classical, unclassified and unavailable observations separately. Also count connection failures and incomplete observations outside the completed-record denominator.

Suppose 100 completed records contain 61 hybrid, 31 classical, 2 unclassified and 6 unavailable results. Report 61 observed hybrid handshakes out of 100 completed records, with 8 unresolved classifications. These numbers illustrate the calculation. They are not deployment data.

## Compare fresh and resumed sessions

Break down results by handshake kind and protocol. A resumed TLS 1.2 connection can skip fresh key exchange entirely. A resumed TLS 1.3 connection can report a group. Use the recorded value. Counting both endpoints or polling on every application read would inflate the totals.

## Investigate a deployment discrepancy

Compare the configured groups for a service build with the actual observed groups in a controlled integration test. Confirm policy, protocol and peer support separately. A classical observation alone does not identify why that group was selected.
