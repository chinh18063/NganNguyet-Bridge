# Signed update channel

Production public RSA XML SHA-256: `5ef5b45190212fca4e8cb0494d2d96748e536b16d25d7eacb197ba62454ac388`.

Use the exact HTTPS manifest URL in release-policy.json. Verify the pinned key fingerprint via the trusted initial setup conversation. Never install the test fixture's key. The private key is stored only as a GitHub Actions secret; the client only needs the public key. Updates require local approval; do not disable it.
