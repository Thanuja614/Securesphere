# RB-001: Credential Compromise Response

1. Verify anomalous login IP/ASN.
2. Revoke active refresh token JTIs in Redis.
3. Enforce MFA re-enrollment and rotate API keys.
