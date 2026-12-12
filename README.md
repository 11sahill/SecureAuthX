# SecureAuthX – Advanced Multi-Factor Authentication Platform

[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?logo=python)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0-00F2FE?logo=flask)](https://flask.palletsprojects.com)
[![Security](https://img.shields.io/badge/OWASP-Top_10_Protected-10B981)](https://owasp.org)
[![License](https://img.shields.io/badge/License-MIT-purple)](#)

**SecureAuthX** is an enterprise-grade, modular, production-style cybersecurity platform built with Python, Flask, PyOTP, JWT, and SQLAlchemy. It implements modern identity and access management (IAM) security controls including Google Authenticator-based TOTP 2FA, encrypted backup recovery codes, brute-force defense with adaptive account lockouts, active session rotation, role-based access control (RBAC), immutable audit trail logging, and live threat telemetry dashboards.

This codebase is specifically engineered to serve as a **complete 45-day advanced cybersecurity training project** for software security engineers, penetration testers, and IAM analysts.

---

## 🛡️ Key Security Capabilities

- 🔐 **Bcrypt Salting & Password Hashing**: Adaptive work factor password salting against rainbow table attacks.
- 📱 **Google Authenticator (TOTP RFC 6238)**: Seamless 2FA onboarding via inline Base64 QR Code rendering with time-drift tolerance.
- 🔑 **Cryptographically Secure Backup Recovery Codes**: 8 single-use hex codes stored as hashes for emergency 2FA bypass.
- 🛑 **Brute-Force & Lockout Protection**: Automatic account locking after 5 consecutive failed login attempts with time-bound cooling periods.
- 🌐 **Session Security & Device Tracking**: Revoke individual or all external sessions instantly; bind sessions to IP & User-Agent signatures.
- 👑 **Role-Based Access Control (RBAC)**: Fine-grained `@role_required` guards separating `ADMIN`, `AUDITOR`, and `USER` privileges.
- 📊 **Immutable Audit Trail & Telemetry**: Comprehensive security logging capturing IP, risk scores, status, and event types with CSV export.
- ⚡ **RESTful JWT Middleware**: RFC 7519 JSON Web Token API endpoints for external microservice integration.

---

## 📂 Project Directory Structure

```
DAV2/
├── app/
│   ├── __init__.py          # Flask Application Factory & Error Handlers
│   ├── config.py            # Security & Environment Configuration
│   ├── models.py            # SQLAlchemy Schema (User, Role, UserSession, RecoveryCode, AuditLog, LoginHistory)
│   ├── utils/
│   │   ├── security.py      # Password Hashing, JWTs, Lockout Engine, Risk Calculation
│   │   ├── mfa.py           # TOTP Secrets, Base64 QR Code Generator, Recovery Codes
│   │   ├── email.py         # Verification & Password Reset Email Service (Dev Fallback)
│   │   └── decorators.py    # Route Security Guards (@login_required, @role_required, @mfa_required, @jwt_required)
│   ├── routes/
│   │   ├── auth.py          # Registration, Login, TOTP Challenge, Email Verification, Password Reset
│   │   ├── mfa.py           # TOTP Setup, Recovery Codes Manager, MFA Disable
│   │   ├── dashboard.py     # User Command Center, Profile, Active Sessions
│   │   ├── admin.py         # Admin Telemetry Dashboard, User Governance, Audit Logs
│   │   └── api.py           # REST API JWT Authentication Endpoints
│   ├── static/
│   │   ├── css/
│   │   │   └── style.css    # Modern Dark Cyberpunk Glassmorphic Design System
│   │   └── js/
│   │       ├── main.js      # Interactive Clipboard, Toasts, Auto-focus Handlers
│   │       └── dashboard.js # Chart.js Security Telemetry Visualizations
│   └── templates/
│       ├── base.html        # Main Navigation & Flash Alert Toasts Layout
│       ├── auth/            # Authentication Views (login, register, mfa_verify, etc.)
│       ├── mfa/             # 2FA Views (setup, recovery_codes, disable)
│       ├── dashboard/       # User Views (index, profile, sessions)
│       ├── admin/           # Admin Views (index, users, audit_logs)
│       └── errors/          # Custom Security Error Pages (404, 403, 500)
├── requirements.txt         # Core Dependencies
├── run.py                   # Server Entrypoint
├── seed.py                  # Database Seeder & Mock Security Telemetry Generator
└── README.md                # Documentation & 45-Day Cybersecurity Syllabus
```

---

## 🚀 Quick Start & Installation

### Prerequisites
- Python 3.10+ installed
- `pip` package manager

### 1. Clone & Set Up Environment
```bash
# Navigate into project directory
cd DAV2

# Create virtual environment
python -m venv venv

# Activate virtual environment
# Windows:
venv\Scripts\activate
# Linux / macOS:
source venv/bin/activate
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Initialize & Seed Database
```bash
python seed.py
```

### 4. Run Development Server
```bash
python run.py
```

Open your browser and navigate to: **`http://127.0.0.1:5000`**

---

## 🔑 Pre-Configured Test Credentials

| Role | Email | Password | 2FA Enrolled |
| :--- | :--- | :--- | :--- |
| **Admin** | `admin@secureauthx.io` | `Admin@123456` | Yes (PyOTP) |
| **Auditor** | `auditor@secureauthx.io` | `Auditor@123456` | No |
| **Standard User** | `user@secureauthx.io` | `User@123456` | No |

---

## 🔒 Threat Modeling & Security Architecture

SecureAuthX incorporates defense-in-depth principles mapped against the **STRIDE Threat Model**:

```
+-----------------------------------------------------------------------------------+
|                                  SecureAuthX Core                                 |
|                                                                                   |
|  [ Client / Browser ] --( TLS / HTTPS )--> [ Flask Route Guard Middleware ]       |
|                                                     |                             |
|       +---------------------------------------------+                             |
|       |                                                                           |
|  [ Bcrypt Hashing ]  [ PyOTP TOTP Engine ]  [ Account Lockout ]  [ Session Table ]|
|       |                     |                      |                     |        |
|  +----+---------------------+----------------------+---------------------+-----+  |
|  |                           SQLAlchemy ORM Layer                              |  |
|  +-----------------------------------------------------------------------------+  |
|                                      |                                            |
|                          [ SQLite / PostgreSQL DB ]                               |
+-----------------------------------------------------------------------------------+
```

1. **Spoofing**: Defended by mandatory TOTP 2FA, salted password hashes, and HTTP-Only session token tracking.
2. **Tampering**: All critical operations (password resets, 2FA setup, account locks) require original session verification or token authorization.
3. **Repudiation**: Immutable audit log table records every authentication attempt, IP address, user-agent, risk score, and event type.
4. **Information Disclosure**: Passwords and backup recovery codes are stored strictly in hashed format. Sensitive inputs use POST bodies.
5. **Denial of Service (DoS)**: Rate-limiting and automatic account lockouts after 5 invalid attempts mitigate brute-force dictionary attacks.
6. **Elevation of Privilege**: Role-based access control (`@role_required('ADMIN')`) guarantees standard users cannot access audit trails or admin controls.

---

## 📡 REST API Reference

SecureAuthX provides a stateless JWT API for external applications:

### `POST /api/v1/auth/login`
- **Request Body**:
  ```json
  {
    "username": "admin@secureauthx.io",
    "password": "Admin@123456"
  }
  ```
- **Response** (`200 OK`):
  ```json
  {
    "access_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6...",
    "refresh_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6...",
    "token_type": "Bearer",
    "user": {
      "id": "...",
      "username": "admin",
      "email": "admin@secureauthx.io",
      "role": "ADMIN"
    }
  }
  ```

### `GET /api/v1/user/profile`
- **Headers**: `Authorization: Bearer <access_token>`
- **Response**: User details object.

### `GET /api/v1/audit-logs`
- **Headers**: `Authorization: Bearer <access_token>` (Admin/Auditor only)
- **Response**: Array of system audit events.

---

## 🎓 45-Day Advanced Cybersecurity Training Syllabus

This project contains a structured 45-day hands-on syllabus designed for software security students and engineering teams:

### **Phase 1: Fundamentals of Identity & Password Security (Days 1–10)**
- **Day 1–3**: Introduction to Authentication vs. Authorization & Cryptographic Passwords.
- **Day 4–6**: Hands-on with Bcrypt, Argon2, Salting, and Work Factors in Python.
- **Day 7–10**: Implementing Secure User Registration, Email Validation Tokens, and Input Sanitization.

### **Phase 2: Multi-Factor Authentication & TOTP Mechanics (Days 11–20)**
- **Day 11–13**: RFC 6238 Time-Based One-Time Password (TOTP) Deep Dive.
- **Day 14–16**: Generating Base32 Secrets & Rendering Base64 QR Codes dynamically.
- **Day 17–18**: Clock Drift Windows and TOTP Verification Logic using `pyotp`.
- **Day 19–20**: Building Single-Use Backup Recovery Code Generators with Cryptographic Hashing.

### **Phase 3: Threat Mitigation & Defense-in-Depth (Days 21–30)**
- **Day 21–23**: Designing Brute-Force Rate Limiters & Account Lockout Algorithms.
- **Day 24–26**: Session Management: Revocation Tables, IP Binding, and Cookie Security Flags (`HttpOnly`, `SameSite`, `Secure`).
- **Day 27–30**: Building Heuristic Risk Scoring Engines based on New IP/User-Agent Detection.

### **Phase 4: Governance, Auditing & API Security (Days 31–40)**
- **Day 31–34**: Designing Role-Based Access Control (RBAC) Decorators in Web Frameworks.
- **Day 35–37**: Building Immutable Security Audit Trails & Forensics Log Exporting.
- **Day 38–40**: JWT (RFC 7519) Access & Refresh Token Architectures and API Security.

### **Phase 5: Capstone Review & Penetration Testing (Days 41–45)**
- **Day 41–42**: Performing OWASP Top 10 Vulnerability Scans & Code Audits on SecureAuthX.
- **Day 43–44**: Automated Security Unit Testing & Threat Modeling Review.
- **Day 45**: Final Capstone Presentation & Production Deployment Hardening.

---

## 📜 License

Distributed under the MIT License. Built for educational, training, and enterprise security implementation purposes.
