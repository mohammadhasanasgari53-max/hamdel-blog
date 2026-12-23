# Email delivery setup

The blog's verification and password-recovery endpoints use the Resend email API. They deliberately return HTTP 503 until the operator configures both Worker bindings below.

## Configure the Worker

1. Open Cloudflare Dashboard → Workers & Pages → fanavari-blog → Settings → Variables and Secrets.
2. Add a secret named `RESEND_API_KEY` and paste the API key privately.
3. Add a text variable named `EMAIL_FROM` containing a sender address on a domain verified in Resend, for example `Technology Blog <noreply@example.com>`.
4. Save and redeploy the Worker.

Never put the API key in GitHub source, a public issue, or a chat message. Do not use an unverified sender domain. Confirm the sender domain and delivery status in Resend before enabling public account recovery.

## Features

- Email verification links expire after one hour and are single-use.
- Password recovery links expire after one hour and are single-use.
- Completing a password reset invalidates all existing sessions.
- Verification and recovery requests have per-IP rate limits.
- Responses do not reveal whether a particular email address has an account.

## Operational notes

The app's current registration flow does not block sign-in or publishing solely because an email has not yet been verified. Verification is available through the account panel. Before making email verification mandatory, add a migration-safe policy and user-facing recovery/support path.
