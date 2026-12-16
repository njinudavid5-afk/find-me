# FINDME --- DIGITAL RESCUE & SENTINEL

## Universal Account Recovery, Intrusion Intelligence & Digital Identity Protection System

### 1. PROJECT VISION

Build a production-grade cybersecurity and digital identity protection
module inside FINDME.

The module must help legitimate account owners recover compromised
accounts, establish ownership, investigate unauthorised access,
understand available geographical evidence, revoke unauthorised sessions
through official channels and protect their digital identities against
future attacks.

The product must feel like a professional incident-response platform
rather than a basic password recovery application.

**CORE PROMISE:**

RECOVER. INVESTIGATE. IDENTIFY. SECURE.

The platform must work with legitimate account owners and must never
facilitate unauthorised account access, covert surveillance, credential
theft or harassment.

------------------------------------------------------------------------

# 2. MAIN SYSTEM ARCHITECTURE

Create two interconnected systems:

**A. FINDME DIGITAL RESCUE**\
Responsible for account ownership verification, recovery assistance,
evidence management and account restoration.

**B. FINDME SENTINEL**\
Responsible for security incident analysis, suspicious-session
intelligence, approximate geographical evidence, threat assessment and
post-recovery monitoring.

Both systems must share a secure incident-management backend.

------------------------------------------------------------------------

# 3. DIGITAL RESCUE --- ACCOUNT REGISTRATION

Allow users to initiate an account recovery case.

Supported platforms should include:

-   Google / Gmail
-   Instagram
-   Facebook
-   Microsoft
-   Steam
-   Discord
-   TikTok
-   X
-   Other platforms through a configurable provider directory.

Collect the following information:

-   Platform being recovered.
-   Account username.
-   Associated email address.
-   Associated phone number, if applicable.
-   Approximate account creation period.
-   Last known successful access.
-   Description of the compromise.
-   Date the incident was discovered.

Never request or store the user's existing third-party account password.

Create a unique incident reference number for every case.

------------------------------------------------------------------------

# 4. MULTI-LAYER ACCOUNT OWNERSHIP VERIFICATION

Develop a dedicated ownership verification engine.

The engine must evaluate independent evidence instead of trusting
personal information alone.

### Verification Layer A --- Email ownership

-   Send a one-time verification challenge.
-   Verify access to a controlled email address.
-   Support verified recovery channels.
-   Never request email passwords.
-   Detect repeated verification attempts.

### Verification Layer B --- Phone ownership

-   OTP-based verification.
-   Phone ownership confirmation.
-   Detection of suspicious verification patterns.
-   Rate limiting and abuse prevention.

### Verification Layer C --- Passkey authentication

-   Implement WebAuthn/FIDO2 for FindMe authentication.
-   Support platform-authorised authentication integrations.
-   Never collect private passkey keys or recovery secrets.

### Verification Layer D --- Identity verification

-   Integrate a reputable identity verification provider.
-   Support consent-based identity verification.
-   Support liveness verification where appropriate.
-   Avoid storing raw biometric information.
-   Never treat facial similarity alone as proof of account ownership.

### Verification Layer E --- Historical ownership evidence

Allow users to submit:

-   Original registration confirmation.
-   Previous account ownership records.
-   Official purchase receipts.
-   Previous security notifications.
-   Official platform recovery correspondence.
-   Relevant screenshots.

Treat all submitted evidence as potentially falsifiable until
independently assessed.

### Verification classifications

**VERIFIED:** Sufficient evidence exists to proceed with supported
recovery assistance.

**NEEDS REVIEW:** Additional independent evidence is required.

**UNVERIFIED:** Ownership has not been established.

Do not allow an unverified user to access another person's private
account information.

Do not automatically approve recovery based on a numerical confidence
score.

------------------------------------------------------------------------

# 5. FINDME SENTINEL --- INTRUSION INTELLIGENCE

Develop an investigation engine that helps legitimate account owners
understand suspicious activity.

### A. Security event ingestion

Accept security information from:

-   Official platform security notifications.
-   Authorised provider APIs.
-   User-submitted login alerts.
-   Legitimately obtained account activity records.
-   Supported security integrations.

Extract available information:

-   Reported IP address.
-   Login timestamp.
-   Reported geographical region.
-   Device type.
-   Browser information.
-   Network provider.
-   Session information, where lawfully available.
-   Authentication event type.

Do not attempt to access private platform databases or obtain login
information without authorisation.

### B. Geographical intelligence

Integrate a reputable IP geolocation data provider.

Where an authorised source provides an IP address:

-   Estimate its geographical region.
-   Display country and region where supported.
-   Display approximate coordinates only when justified by the
    provider's accuracy.
-   Identify the reported network provider.
-   Identify whether the provider flags VPN, proxy or hosting
    infrastructure.
-   Show the date and source of the information.

**IMPORTANT:** IP geolocation is approximate. It must never be presented
as a confirmed physical location or proof of an individual's identity.

Do not attempt to identify residential addresses or track a suspected
individual.

### C. Geographical investigation map

Build an interactive map displaying relevant security events.

Map requirements:

-   Display reported login locations.
-   Display event timestamps.
-   Show geographical uncertainty.
-   Distinguish confirmed account activity from user-submitted claims.
-   Display the source of every location.
-   Allow users to inspect individual events.
-   Provide an incident timeline.

Use MapLibre with appropriately licensed geographical data.

Do not expose investigation maps publicly.

### D. Evidence correlation

Develop a correlation engine that compares:

-   Login notifications.
-   Device information.
-   IP geolocation.
-   Event timestamps.
-   Historical account activity.
-   User-submitted incident evidence.

Identify inconsistencies and suspicious patterns.

Never automatically conclude that a particular person is responsible for
an intrusion.

------------------------------------------------------------------------

# 6. ACCOUNT CONTAINMENT AND RESTORATION ENGINE

This is one of the most important components.

FindMe must help the legitimate account owner regain control and prevent
continued unauthorised access.

### Recovery procedure

**STEP 1 --- Establish ownership.**

Complete the ownership verification process.

**STEP 2 --- Determine account status.**

Identify whether the owner:

-   Still has account access.
-   Has lost access.
-   Has lost access to their recovery email.
-   Has experienced unauthorised account changes.
-   Has received suspicious login notifications.

**STEP 3 --- Official recovery.**

Provide platform-specific recovery instructions and official recovery
links.

Use authorised APIs and OAuth integrations where available.

Never bypass platform authentication.

**STEP 4 --- Session containment.**

Help the legitimate owner:

-   Review active sessions.
-   Identify unfamiliar devices.
-   Revoke unauthorised sessions through official provider interfaces.
-   Remove unfamiliar connected applications.
-   Review recovery email addresses and phone numbers.
-   Secure associated authentication methods.

Where a provider supports an authorised session-revocation API,
integrate it with explicit user authorisation.

Otherwise, guide the user to the provider's official security settings.

**STEP 5 --- Credential protection.**

Guide the owner through:

-   Changing compromised passwords through official channels.
-   Enabling multifactor authentication.
-   Registering passkeys.
-   Reviewing recovery codes.
-   Securing the associated email account.
-   Removing unfamiliar authentication methods.

**STEP 6 --- Recovery confirmation.**

Only mark the account restored when the owner confirms successful
access.

Only mark unauthorised sessions revoked when the relevant provider
confirms the action or the owner supplies verifiable confirmation.

------------------------------------------------------------------------

# 7. RECOVERY LOCKDOWN PROTOCOL (RLP)

Develop an anti-impersonation system that protects victims from
fraudulent recovery attempts.

When suspicious recovery activity is detected:

1.  Suspend automatic recovery approval.
2.  Preserve the evidence securely.
3.  Notify the legitimate user through an independently verified
    channel.
4.  Require additional verification.
5.  Escalate unresolved cases to authorised human review.
6.  Maintain an audit trail.
7.  Avoid locking the legitimate owner out of their existing account.

Implement protection against:

-   Stolen passwords.
-   Reused passwords.
-   Phishing.
-   OTP interception.
-   SIM-swap-related risks.
-   Compromised email accounts.
-   Forged screenshots.
-   Replayed verification attempts.
-   Fraudulent identity submissions.

Do not assume that several pieces of information obtained from the same
compromised email account constitute independent proof.

------------------------------------------------------------------------

# 8. UNIVERSAL INCIDENT EVIDENCE VAULT

Build an encrypted evidence-management system.

Supported evidence:

-   Screenshots.
-   Security notifications.
-   Login records.
-   Email correspondence.
-   Account recovery messages.
-   Relevant documents.
-   Incident timestamps.

Security requirements:

-   AES-256-GCM encryption.
-   Encryption in transit.
-   Strict access control.
-   Secure key management.
-   Evidence integrity verification.
-   Tamper-evident audit records.
-   Data retention controls.
-   Secure deletion procedures.

Use cryptographic hashes to identify changes to stored evidence.

Do not expose evidence to other users.

------------------------------------------------------------------------

# 9. LIVE INCIDENT RESPONSE DASHBOARD

Create a professional security operations interface.

### A. Victim Account

Display:

-   Platform.
-   Username.
-   Ownership verification status.
-   Recovery status.
-   Associated recovery channels in masked form.

### B. Intrusion Intelligence

Display:

-   Available suspicious login events.
-   Reported IP addresses where authorised.
-   Approximate geographical regions.
-   Device information.
-   Timestamps.
-   Evidence sources.
-   Confidence and limitations.

### C. Geographical Intelligence

Interactive map showing relevant security events.

Each event must have:

-   Location estimate.
-   Timestamp.
-   Source.
-   Accuracy limitations.
-   Event classification.

### D. Containment Centre

Display:

-   Unauthorised sessions requiring review.
-   Official session-revocation instructions.
-   Password security recommendations.
-   MFA status.
-   Recovery channel review.
-   Connected application review.

### E. Recovery Progress

Use a structured progress tracker:

1.  Incident registered.
2.  Ownership verification.
3.  Evidence collection.
4.  Investigation.
5.  Official recovery initiated.
6.  Account access restored.
7.  Unauthorised sessions revoked.
8.  Security hardening completed.

------------------------------------------------------------------------

# 10. SECURITY RISK ENGINE

Build a risk-assessment engine that evaluates suspicious incidents.

Potential indicators:

-   Unfamiliar login events.
-   Unexpected recovery-channel changes.
-   Multiple failed verification attempts.
-   Conflicting ownership evidence.
-   Suspicious session notifications.
-   Unusual account-security changes.
-   Repeated recovery attempts.

Provide three risk classifications:

**LOW:** No substantial suspicious indicators identified.

**ELEVATED:** One or more concerning indicators require investigation.

**HIGH:** Multiple significant indicators require additional
verification and human review.

Explain why each classification was assigned.

Never use risk scores as conclusive proof of criminal activity.

------------------------------------------------------------------------

# 11. AUTOMATED VICTIM NOTIFICATIONS

Implement configurable security notifications.

Notify users when:

-   A recovery case is initiated.
-   Ownership verification changes.
-   Additional evidence is required.
-   A suspicious event is recorded.
-   A recovery action is completed.
-   A security recommendation requires attention.
-   The recovery case is closed.

Notifications must not reveal sensitive account information on an
unverified device.

------------------------------------------------------------------------

# 12. POST-RECOVERY PROTECTION

Once an account is restored, create a personalised security checklist.

Include:

-   Password security review.
-   MFA activation.
-   Passkey registration.
-   Recovery email verification.
-   Phone number verification.
-   Connected application review.
-   Active session review.
-   Device security review.
-   Security notification activation.

Allow the user to track completion.

Provide optional ongoing monitoring through authorised integrations.

Do not claim to monitor third-party accounts continuously without an
actual supported integration.

------------------------------------------------------------------------

# 13. TECHNICAL ARCHITECTURE

Build the system as modular services.

Suggested components:

1.  Authentication Service.
2.  Ownership Verification Service.
3.  Incident Management Service.
4.  Evidence Vault Service.
5.  Sentinel Intelligence Engine.
6.  IP Geolocation Adapter.
7.  Account Provider Integration Layer.
8.  Recovery Workflow Engine.
9.  Notification Service.
10. Audit and Compliance Service.

Suggested technologies:

**Frontend:**

-   React or Next.js.
-   TypeScript.
-   Tailwind CSS.
-   Responsive mobile-first interface.

**Backend:**

-   Python FastAPI.
-   PostgreSQL.
-   Redis for rate limiting and temporary state.
-   Secure object storage for evidence.
-   Background workers for processing.

**Security:**

-   WebAuthn/FIDO2.
-   OAuth 2.0 / OpenID Connect.
-   AES-256-GCM.
-   TLS.
-   Role-based access control.
-   Secure secret management.

**Mapping:**

-   MapLibre.
-   OpenStreetMap-compatible data.
-   A reputable IP geolocation provider.

Do not hardcode API keys or secrets.

Use environment variables and secure secret storage.

------------------------------------------------------------------------

# 14. USER INTERFACE AND DESIGN

The interface must feel like an enterprise-grade cybersecurity product.

Visual direction:

-   Professional futuristic dark interface.
-   Deep charcoal backgrounds.
-   Subtle blue and amber accents.
-   Clean typography.
-   High-contrast security statuses.
-   Professional interactive maps.
-   Smooth transitions.
-   Minimal visual clutter.
-   Responsive mobile and desktop layouts.

Create the following screens:

1.  Digital Rescue Home.
2.  New Recovery Case.
3.  Ownership Verification.
4.  Evidence Submission.
5.  Sentinel Investigation.
6.  Geographical Intelligence.
7.  Account Containment.
8.  Recovery Progress.
9.  Post-Recovery Security.
10. Incident History.
11. Privacy and Security Settings.

Use realistic loading, empty, error and success states.

Do not use fake live data or pretend integrations.

------------------------------------------------------------------------

# 15. LEGAL, PRIVACY AND SECURITY REQUIREMENTS

Design with applicable data protection requirements in mind, including
Kenya's Data Protection Act 2019 where applicable, and relevant
international privacy obligations.

Mandatory requirements:

-   Explicit consent.
-   Data minimisation.
-   Purpose limitation.
-   Secure processing.
-   Retention controls.
-   User-accessible privacy settings.
-   Secure evidence deletion.
-   Appropriate access restrictions.
-   Transparent data handling.

Never:

-   Steal passwords.
-   Access private accounts without authorisation.
-   Bypass authentication.
-   Perform covert tracking.
-   Expose private residential addresses.
-   Attempt to compromise suspected devices.
-   Automatically accuse individuals of hacking.
-   Claim to have removed an intruder without provider confirmation.

Provide an escalation pathway to official platform support and
appropriate authorities when necessary.

------------------------------------------------------------------------

# 16. API AND INTEGRATION REQUIREMENTS

Create a provider adapter architecture.

Every provider integration must document:

-   Available API capabilities.
-   Authentication requirements.
-   Permissions.
-   Rate limits.
-   Supported security actions.
-   Unsupported actions.
-   Error handling.
-   Integration status.

Clearly distinguish between:

**CONNECTED:** A real authorised integration is operational.

**PARTIAL:** Only some capabilities are supported.

**MANUAL:** The user must complete the action through the official
provider interface.

**UNAVAILABLE:** No supported integration exists.

Never simulate a successful account recovery or session termination.

------------------------------------------------------------------------

# 17. TESTING AND QUALITY ASSURANCE

Test the system against realistic scenarios:

**Scenario A:** A legitimate user still has access but detects
suspicious activity.

**Scenario B:** A legitimate user has lost access to their account.

**Scenario C:** An attacker knows the victim's personal information but
cannot establish independent ownership.

**Scenario D:** The associated email account is also compromised.

**Scenario E:** A legitimate recovery request contains conflicting
evidence.

**Scenario F:** An IP address belongs to a VPN or mobile carrier and
cannot reliably establish geographical location.

**Scenario G:** A provider does not offer a session-revocation API.

**Scenario H:** A fraudulent recovery request attempts to trigger
account lockdown.

Verify that the system handles each scenario safely and accurately.

Include automated tests, integration tests and security assessments.

------------------------------------------------------------------------

# 18. FINAL DELIVERABLES

Build an actual functioning application module, not a static mockup.

Deliver:

-   Complete frontend.
-   Working backend.
-   Database schema.
-   Authentication system.
-   Ownership verification workflows.
-   Evidence management.
-   Sentinel investigation engine.
-   Interactive geographical intelligence dashboard.
-   Provider integration framework.
-   Recovery progress tracking.
-   Security audit system.
-   API documentation.
-   Deployment instructions.
-   Automated tests.

If third-party credentials, paid APIs or provider approvals are
unavailable, implement the integration interface and clearly mark it as
awaiting configuration.

------------------------------------------------------------------------

## FINAL PRODUCT STANDARD

FINDME DIGITAL RESCUE must become a trustworthy account-recovery
assistance and digital incident-response platform.

Its central objective is to help legitimate owners regain control,
understand available intrusion evidence, remove unauthorised access
through official mechanisms and prevent repeat compromises.

FINDME SENTINEL must protect the victim without becoming a surveillance
or retaliation tool.

Build for security, reliability, transparency and scalability.
