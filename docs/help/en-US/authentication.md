---
id: authentication
title: Sign-in and account security
summary: How to sign in, bind two-factor authentication, reset your password, and use third-party accounts.
tags: [sign-in, 2FA, password, OAuth2]
---

# Sign-in and account security

## Signing in

1. Open your browser and navigate to the system address
2. Enter your username and password
3. If a captcha is displayed, complete it as instructed
4. Click the "Sign in" button

### Keep me signed in

Check "Keep me signed in" to extend your session and avoid frequent re-login.

### Forgot password

1. Click "Forgot password" on the sign-in page
2. Enter your registered email
3. After receiving the reset email, click the link to set a new password

## Two-factor authentication (2FA)

2FA adds an extra layer of security to your account. Once bound, you need a dynamic verification code in addition to your password when signing in.

### Binding 2FA

1. After signing in, the system may prompt you to bind 2FA
2. Select a verification method (default: TOTP token)
3. Scan the QR code on screen with an authenticator app (e.g., Google Authenticator)
4. Enter the 6-digit code from the authenticator to confirm binding
5. **Save your recovery codes securely** — you can use them to sign in if you lose your phone

### Signing in with 2FA

1. After entering your username and password, the page asks for a verification code
2. Open your authenticator app and enter the current 6-digit code
3. If you cannot use the authenticator, click "Use recovery code" and enter a saved recovery code

### Unbinding 2FA

1. Go to your personal settings
2. Select unbind 2FA
3. Enter the current verification code to confirm

## Third-party sign-in

If the administrator has configured third-party sign-in, buttons appear on the sign-in page:

- **GitHub**: Click the GitHub icon, authorize on GitHub, and sign in automatically
- **Google**: Click the Google icon, authorize on Google, and sign in automatically
- **Microsoft**: Click the Microsoft icon, authorize on Microsoft, and sign in automatically

## Signing out

Click your user avatar in the top-right corner of the top bar, then select "Sign out".
