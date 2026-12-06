---
id: security-overview
title: Account and data security
summary: Learn how the system protects your account and data, and the security practices you should follow.
tags: [security, account, data protection]
---

# Account and data security

## Protecting your account

### Bind two-factor authentication

Two-factor authentication (2FA) is the most important measure to protect your account. Once bound, even if your password is leaked, others cannot sign in.

- **All users are recommended to bind 2FA**
- Administrators may require mandatory 2FA binding — you cannot enter the system without it
- When binding, make sure to save your recovery codes — you can use them to sign in if you lose your authenticator

### Password security

- Use a complex password with uppercase and lowercase letters, numbers, and special characters
- Do not reuse passwords from other websites
- Change your password periodically
- Change your password immediately if you suspect it has been compromised

### Sign-in protection

- The system tracks consecutive sign-in failures; accounts are temporarily locked after too many failures
- After signing out, the current session token becomes invalid immediately
- Do not check "Keep me signed in" on public computers

## High-risk operation protection

The following operations require additional security verification:

- **Delete node**: Confirmation dialog + 2FA verification code
- **Reset node token**: Confirmation dialog + 2FA verification code
- **Modify security settings**: 2FA verification code
- **Execute dangerous commands**: The system detects them and shows a warning

## Data security

### How your data is protected

- All API communication uses JWT authentication with time-limited tokens
- Sensitive information (such as node tokens) is not fully displayed in the interface
- Operation logs are automatically recorded for audit traceability
- Different users can only access data within their permission scope

### What you should watch out for

- Do not share your account credentials with others
- Do not save your sign-in state on unauthorized devices
- Contact your administrator promptly if you notice unusual operation records
- Sign out or lock your screen when leaving your computer
