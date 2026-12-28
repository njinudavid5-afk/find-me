# FindMe Firestore Security Specification

## Data Invariants
1. **Default Deny**: No path is readable or writable unless explicitly matched and verified.
2. **Verified Identity**: All writes require `request.auth != null && request.auth.token.email_verified == true`.
3. **PII Isolation**: Email addresses and photo URLs are stored strictly inside `/users/{userId}/private/profile`, never in `/users/{userId}` or dossier documents.
4. **Master Gate**: Every observable under `/users/{userId}/dossiers/{dossierId}/observables/{obsId}` verifies the parent dossier exists and belongs to `userId`.
5. **No Self-Assigned Privileges**: Users cannot write to `/admins/{uid}` or set role fields on their own profile.
6. **Immutability & Append-Only Logs**: `ownerId`, `uid`, `dossierId`, and `createdAt` cannot change after creation; `/users/{userId}/auditLogs/{logId}` blocks all `update` and `delete` operations.
7. **Terminal State Locking**: Once a dossier's `status` is `'archived'`, non-admin updates are blocked.
8. **Server Timestamp Integrity**: `createdAt` and `updatedAt` must equal `request.time`.
9. **Path & Size Hardening**: All document IDs match `^[a-zA-Z0-9_\-]+$` (<= 128 chars) and all strings/lists have strict size bounds.

## Dirty Dozen Adversarial Payloads (Must Return PERMISSION_DENIED)
1. **Identity Spoofing on Profile Create**: User A writes `/users/userA` with `{ uid: "userB", ... }`.
2. **Shadow Field Injection on Profile Update**: User A updates `/users/userA` with `{ displayName: "Ok", isAdmin: true, updatedAt: SERVER_TIME }`.
3. **Email Spoofing Admin Bypass**: Token has `email: "d.4.v.i.n.s.c.i@gmail.com"` with `email_verified: false`.
4. **Cross-User PII Read**: User A reads `/users/userB/private/profile`.
5. **Self-Admin Elevation**: User A creates `/admins/userA`.
6. **Dossier Owner Forgery**: User A creates `/users/userA/dossiers/d1` with `{ ownerId: "userB", ... }`.
7. **ID Poisoning Attack**: User A creates `/users/userA/dossiers/` with a 200-char ID containing spaces/dots.
8. **Value Poisoning on Dossier Update**: User A updates `title` with a 500-char string (exceeds `maxLength: 160`).
9. **Terminal State Tampering**: User A updates a dossier whose existing `status == "archived"`.
10. **Orphaned Observable Write**: User A creates `/users/userA/dossiers/nonexistent/observables/o1`.
11. **Audit Log Erasure/Mutation**: User A attempts `update` or `delete` on `/users/userA/auditLogs/l1`.
12. **Client-Spoofed Timestamp / Unbounded Tags**: User A creates a dossier with `createdAt` set to a past client timestamp or `tags` containing 15 items.
