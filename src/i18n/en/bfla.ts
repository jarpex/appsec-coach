import type { SnippetEnMap } from '../snippetEn'
const map: SnippetEnMap = {
  'go-bfla-gin-delete-user-01': {
    title: 'Go (Gin): Deleting any user without an admin role check',
    hints: [
      'authMiddleware checks authentication, but who is allowed to call DELETE /users/:id?',
      'In deleteUserAccount there is neither an admin role check nor a targetID == currentUserID match check.',
      'Add an RBAC middleware requireRole("admin") on administrative routes.',
    ],
    explanation: {
      rootCause:
        'The DELETE /api/v1/users/:id route is protected only by an authentication check (authMiddleware), but does not verify the administrator role (BFLA).',
      exploitation:
        'Any authenticated user calls DELETE /api/v1/users/42 and deletes other users’ accounts.',
      fixNotes:
        'Attach a role-check middleware (requireRole("admin")) to the privileged DELETE /users/:id endpoint.',
      interviewChecklist: [
        'Distinguish authentication (authMiddleware) from function authorization (RBAC)',
        'Add requireRole("admin") on DELETE /users/:id',
      ],
    },
  },
  'python-bfla-fastapi-assign-role-02': {
    title: 'Python (FastAPI): Assigning a role to a user without an admin privileges check',
    hints: [
      'The get_current_active_user dependency only checks that the user is logged in and active.',
      'Inside assign_user_role, current_user.role is never checked.',
      'Any user can call POST /api/v1/users/assign-role with their own user_id and new_role="admin".',
    ],
    explanation: {
      rootCause:
        'The /users/assign-role endpoint uses the get_current_active_user dependency without an admin role check (and without validating allowed roles).',
      exploitation:
        'A regular user sends {"user_id": <their_id>, "new_role": "admin"} and escalates their own privileges (Privilege Escalation).',
      fixNotes:
        'Use the Depends(require_admin) dependency and restrict new_role to a whitelist (Literal / Enum).',
      interviewChecklist: [
        'Notice the absence of a current_user role check in /users/assign-role',
        'Add Depends(require_admin) and an Enum/whitelist for new_role',
      ],
    },
  },
  'js-bfla-express-approve-payout-03': {
    title: 'Node.js (Express): Missing requireAdmin middleware on the payout approval handler',
    hints: [
      'Compare the middleware chain in GET /admin/payouts and POST /admin/payouts/:payoutId/approve.',
      'The POST route forgot to specify the requireAdmin middleware!',
      'Move router.use("/admin", verifyJwt, requireAdmin) up to the route-group level.',
    ],
    explanation: {
      rootCause:
        'The administrative route POST /admin/payouts/:payoutId/approve specifies only verifyJwt but omits requireAdmin.',
      exploitation:
        'Any authenticated user can approve a payout (approvePayout) by its ID.',
      fixNotes:
        'Apply verifyJwt and requireAdmin centrally to the entire /admin prefix via router.use("/admin", verifyJwt, requireAdmin).',
      interviewChecklist: [
        'Find the missing requireAdmin on POST /admin/payouts/:payoutId/approve',
        'Suggest a centralized router.use("/admin", verifyJwt, requireAdmin)',
      ],
    },
  },
  'java-bfla-spring-flush-cache-04': {
    title: 'Java (Spring Boot): @PreAuthorize("isAuthenticated()") at the whole-controller level',
    hints: [
      'The class is annotated with @PreAuthorize("isAuthenticated()"). Is that enough for flushAllCaches()?',
      'isAuthenticated() only checks that the user is logged in, not the ADMIN / OPS role.',
      'The flushAllCaches() method needs @PreAuthorize("hasRole(\'ADMIN\')").',
    ],
    explanation: {
      rootCause:
        'The @PreAuthorize("isAuthenticated()") annotation at the controller level allows any authenticated user to call the administrative method flushAllCaches().',
      exploitation:
        'A regular user sends POST /api/v1/system/cache/flush-all and causes performance degradation (DoS on the DB) by flushing all caches.',
      fixNotes:
        'Explicitly restrict administrative methods with @PreAuthorize("hasRole(\'ADMIN\')") (or move them into a separate admin controller).',
      interviewChecklist: [
        'Understand that @PreAuthorize("isAuthenticated()") does not check the role',
        'Add @PreAuthorize("hasRole(\'ADMIN\')") on flushAllCaches()',
      ],
    },
  },
  'cs-bfla-aspnet-export-csv-05': {
    title: 'C# (ASP.NET Core): The [Authorize] attribute without Roles on bulk customer export',
    hints: [
      'The [Authorize] attribute on the controller allows access to any authenticated user.',
      'The ExportAllCustomersCsv() method exports the database of ALL customers but has no [Authorize(Roles = "Admin")].',
      'Any customer can download customers_full.csv (a mass leak of personal data).',
    ],
    explanation: {
      rootCause:
        'The controller-level [Authorize] attribute protects GetOwnProfile() but leaves the administrative ExportAllCustomersCsv() accessible to any logged-in user.',
      exploitation:
        'A regular shopper calls GET /api/v1/customers/export-csv and downloads a CSV with the entire customer database.',
      fixNotes:
        'Add [Authorize(Roles = "...")] or [Authorize(Policy = "...")] to the privileged ExportAllCustomersCsv action.',
      interviewChecklist: [
        'Distinguish [Authorize] from [Authorize(Roles = "...")]',
        'Restrict ExportAllCustomersCsv to the administrative role',
      ],
    },
  },
  'php-bfla-laravel-remove-member-06': {
    title: 'PHP (Laravel): Checking organization membership without checking the role within the organization',
    hints: [
      'The controller honestly checks that $actor belongs to organization $org (no cross-tenant IDOR).',
      'But is $actor’s role within the organization (owner / admin vs regular viewer/member) checked?',
      'A regular organization member can delete the owner or any other colleague!',
    ],
    explanation: {
      rootCause:
        'Only the fact of membership in the organization (exists()) is checked, but not the member’s functional role (owner/admin) for the delete operation.',
      exploitation:
        'An ordinary employee with the viewer/member role calls removeMember and deletes administrators and the organization owner.',
      fixNotes:
        'Check not only organization membership but also the role/permission for the action (via a pivot role or a Laravel Policy).',
      interviewChecklist: [
        'See that exists() protects against cross-tenant access but not against BFLA within the tenant',
        'Check the actor’s role within the organization (owner/admin)',
      ],
    },
  },
  'python-bfla-django-delete-audit-07': {
    title: 'Python (Django): Checking is_staff only for GET while leaving DELETE open',
    hints: [
      'In the GET branch, request.user.is_staff is checked.',
      'And in the DELETE branch?',
      'Any authenticated user (@login_required) can send DELETE and delete all AuditLog!',
    ],
    explanation: {
      rootCause:
        'The permission check request.user.is_staff is placed only inside the GET branch, while the DELETE branch is protected only by the @login_required decorator.',
      exploitation:
        'A regular authenticated user sends a DELETE request and wipes the entire security audit log.',
      fixNotes:
        'Move the access-permission check (is_staff / is_superuser / @permission_required) before the branching on HTTP methods.',
      interviewChecklist: [
        'Find the unprotected DELETE branch',
        'Move the permission check before if request.method == ...',
      ],
    },
  },
  'ts-bfla-graphql-ratelimit-08': {
    title: 'TypeScript (GraphQL / Apollo): A mutation that changes a global limit without a role check',
    hints: [
      'In the updateGlobalRateLimit mutation resolver, if (!context.user) is checked.',
      'But the user’s role (context.user.role) is not checked.',
      'Any logged-in user can set global_rate_limit_rpm = 1 and take down the whole platform (DoS).',
    ],
    explanation: {
      rootCause:
        'The GraphQL mutation updateGlobalRateLimit checks only authentication (!context.user), but not the administrative role.',
      exploitation:
        'Any user calls the mutation updateGlobalRateLimit(rpm: 1) and paralyzes the API.',
      fixNotes:
        'Check the role/permissions at the start of every GraphQL resolver (or via an auth directive / shield middleware).',
      interviewChecklist: [
        'See the check of only !context.user in an administrative mutation',
        'Add an ADMIN role check (FORBIDDEN)',
      ],
    },
  },
  'go-bfla-gateway-header-09': {
    title: 'Go (net/http): Trusting the client header X-Gateway-User-Role without isolation',
    hints: [
      'Where does the service get the user role for the critical suspendTenant operation?',
      'The X-Gateway-User-Role header is taken straight from the incoming HTTP request without cryptographic verification.',
      'If the service is reachable directly (inside the network/pod, or when the gateway fails to strip the header), anyone can forge X-Gateway-User-Role: superadmin.',
    ],
    explanation: {
      rootCause:
        'The service blindly trusts the unprotected HTTP header X-Gateway-User-Role instead of cryptographically verifying a signed token (JWT / mTLS).',
      exploitation:
        'By bypassing the API gateway (or when the proxy does not forcibly overwrite the header), an attacker sends X-Gateway-User-Role: superadmin and blocks any tenant.',
      fixNotes:
        'Use Zero-Trust authorization in the service itself (verify a signed JWT with a role, mTLS, an HMAC-signed context from the gateway), not raw headers.',
      interviewChecklist: [
        'Point out the danger of trusting the raw X-Gateway-User-Role header',
        'Suggest verifying a signed JWT / mTLS at the microservice level',
      ],
    },
  },
  'ts-bfla-react-frontend-only-10': {
    title: 'TypeScript (React): Hiding a button in the UI as the only protection for an admin endpoint',
    hints: [
      'The React component has a check if (currentUser.role !== "admin") return null;.',
      'Does this hide the POST /api/v1/users/:id/promote endpoint itself from a direct curl call?',
      'Frontend role checks are only UX; authorization must be on the backend (plus storing access_token in localStorage is vulnerable to XSS).',
    ],
    explanation: {
      rootCause:
        'Restricting button visibility in React does not protect the server API: if the backend relies on a regular user not seeing the button in the UI, the /promote endpoint remains open (BFLA).',
      exploitation:
        'An attacker reads the URL from the JS bundle and directly calls POST /api/v1/users/{id}/promote with their own token.',
      fixNotes:
        'Authorization and role checks must be enforced on the server (backend) for every endpoint; the UI check serves only the interface.',
      interviewChecklist: [
        'Explain that hiding a button in React is not an access control',
        'Point out the need for server-side RBAC on /promote',
      ],
    },
  },
  'python-bfla-nginx-flask-trailing-slash-11': {
    title: 'Nginx + Python (Flask): Bypassing an ACL on the API gateway via a trailing slash /',
    hints: [
      'Compare the Nginx rule location = /api/v1/admin/users with the routes in Flask app.py.',
      'location = ... in Nginx requires an exact match without a trailing slash!',
      'A request to GET /api/v1/admin/users/ will fall into the general location /api/v1/ (bypassing allow/deny), and Flask will accept it and return all users (@jwt_required does not check the admin role)!',
    ],
    explanation: {
      rootCause:
        'A routing mismatch between Nginx (exact match location = /api/v1/admin/users) and Flask (@app.route("/api/v1/admin/users/")), combined with the absence of an admin role check in Flask itself.',
      exploitation:
        'Any authenticated user requests GET /api/v1/admin/users/ — Nginx lets it through location /api/v1/, and Flask returns the list of all users.',
      fixNotes:
        'Check roles directly in application code (do not rely only on the Nginx ACL) and use prefix location rules ^~ /api/v1/admin/.',
      interviewChecklist: [
        'Find the discrepancy Nginx location = /api/v1/admin/users vs Flask .../users/',
        'Point out the absence of a role check in Flask (@jwt_required is not enough)',
      ],
    },
  },
  'js-bfla-express-method-only-12': {
    title: 'JavaScript (Express middleware): Checking the role only for GET while leaving DELETE open',
    hints: [
      'Look at the condition in the middleware: req.path.startsWith("/api/v1/staff") && req.method === "GET".',
      'What happens if a regular user sends DELETE /api/v1/staff/tickets/123?',
      'The middleware will let the request through (since the DELETE method != GET), and the ticket will be deleted! (Plus a path without normalization can be bypassed via /api/v1/../api/v1/staff.)',
    ],
    explanation: {
      rootCause:
        'The middleware checks the staff/admin role only when req.method === "GET", leaving the route DELETE /api/v1/staff/tickets/:id accessible to any user.',
      exploitation:
        'A regular user sends DELETE /api/v1/staff/tickets/123 and deletes any support tickets.',
      fixNotes:
        'Remove the filter && req.method === "GET" and bind the authorization middleware to all methods of the /api/v1/staff prefix.',
      interviewChecklist: [
        'Find the condition && req.method === "GET" in the authz middleware',
        'Remove the method restriction and protect all methods of /api/v1/staff',
      ],
    },
  },
  'kotlin-bfla-ktor-disable-2fa-13': {
    title: 'Kotlin (Ktor - Mobile BFF): Disabling 2FA for any account without a role or owner check',
    hints: [
      'authenticate("mobile-jwt") checks the validity of the JWT. But who can disable 2FA for {targetId}?',
      'principal.subject and the role from the JWT are not compared against targetId at all!',
      'Any mobile app user can disable 2FA for any other account.',
    ],
    explanation: {
      rootCause:
        'The route DELETE /api/mobile/v1/accounts/{targetId}/2fa checks only the presence of a JWT, without checking either the support/admin role or a principal.subject == targetId match.',
      exploitation:
        'An authenticated user sends DELETE with another user’s targetId and disables the victim’s two-factor authentication.',
      fixNotes:
        'Check for admin privileges or a callerId == targetId match (and require re-confirmation by password/OTP to disable 2FA).',
      interviewChecklist: [
        'Notice the absence of role and callerId checks in the Ktor route',
        'Add an access-permission check before disableTwoFactor(targetId)',
      ],
    },
  },
  'swift-bfla-ios-client-check-14': {
    title: 'Swift (iOS): Checking the isModerator flag only on the client before the API request',
    hints: [
      'The iOS app has a guard session.currentUser?.isModerator == true.',
      'Is a client-side check reliable in a mobile app?',
      'An attacker can intercept the request via a proxy or decompile the binary and call /v1/moderation/ban directly (if there is no server-side role check, this is BFLA).',
    ],
    explanation: {
      rootCause:
        'Relying on the isModerator check on the client (in the iOS app) is insecure: client code and requests are fully controlled by the user.',
      exploitation:
        'An attacker extracts the /v1/moderation/ban endpoint from the iOS app binary and calls it directly via curl/Burp Suite with their accessToken.',
      fixNotes:
        'The server must independently verify the moderator role from the token/DB at the /v1/moderation/ban endpoint; the client guard is only UX.',
      interviewChecklist: [
        'Explain that a client-side check in a mobile app is easily bypassed',
        'Require enforced RBAC on the server',
      ],
    },
  },
  'swift-bfla-vapor-approve-refund-15': {
    title: 'Swift (Vapor): Approving a refund by a regular user',
    hints: [
      'The routes are grouped under UserBearerAuthenticator() and User.guardMiddleware().',
      'Look at the second route: POST /api/v1/refunds/:refundID/approve.',
      '_ = try req.auth.require(User.self) checks only authentication, but not the admin/finance role!',
    ],
    explanation: {
      rootCause:
        "The group middleware checks only User authentication, but not the operator/admin role on the financial refund-approval handler.",
      exploitation:
        'Any authenticated user calls POST /api/v1/refunds/{id}/approve and approves a refund to themselves.',
      fixNotes:
        'Add role-check middleware (or guard user.role == .financeAdmin) for administrative routes in Vapor.',
      interviewChecklist: [
        'Find _ = try req.auth.require(User.self) without a role check',
        'Add a role check or a separate AdminRoleMiddleware',
      ],
    },
  },
  'go-bfla-grpc-interceptor-16': {
    title: 'Go (gRPC Interceptor): Authentication without a permission check on the called method',
    hints: [
      'The interceptor checks the token and puts user_id into the context.',
      'Are roles/scopes passed into the context, or is info.FullMethod checked?',
      'If the same gRPC server has administrative RPC methods, any valid token will gain access to them without a permission check on info.FullMethod!',
    ],
    explanation: {
      rootCause:
        'AuthUnaryInterceptor performs only authentication and passes user_id through, without checking permissions/roles for the called RPC method (info.FullMethod) and without putting roles into the context.',
      exploitation:
        'A client with a regular token calls a privileged gRPC method (for example, /admin.AdminService/DeleteAll), bypassing authorization.',
      fixNotes:
        'Implement an authorization interceptor (or a check inside each RPC method) based on a role-to-info.FullMethod mapping table, returning codes.PermissionDenied.',
      interviewChecklist: [
        'Note that AuthUnaryInterceptor does only AuthN, not AuthZ by info.FullMethod',
        'Add an RBAC interceptor with codes.PermissionDenied',
      ],
    },
  },
  'rust-bfla-actix-feature-flag-17': {
    title: 'Rust (Actix-web): Changing internal feature flags without a role check',
    hints: [
      'The AuthenticatedUser extractor confirms that the user is logged in.',
      'Note the line let _ = user.user_id; — are the permissions to change feature flags checked?',
      'A specialized AdminUser extractor (or a role check in the handler) is needed.',
    ],
    explanation: {
      rootCause:
        'The /api/v1/internal/feature-flags endpoint accepts any AuthenticatedUser and ignores their role (let _ = user.user_id;).',
      exploitation:
        'Any authenticated user enables or disables arbitrary feature flags across the whole platform.',
      fixNotes:
        'Use a type-safe AdminUser extractor in Actix-web that checks the admin role and returns 403 Forbidden.',
      interviewChecklist: [
        'Find let _ = user.user_id; on an administrative handler',
        'Replace the AuthenticatedUser extractor with AdminUser',
      ],
    },
  },
  'cpp-bfla-grpc-maintenance-18': {
    title: 'C++ (gRPC Microservice): Switching maintenance mode with any valid service token',
    hints: [
      'VerifyServiceToken(context, &caller) fills the caller structure and checks the token signature.',
      'Is it then checked which exact service or role (caller.HasScope / caller.service_name) calls SetMaintenanceMode?',
      'Any compromised or secondary microservice can put the system into maintenance mode (DoS).',
    ],
    explanation: {
      rootCause:
        'The SetMaintenanceMode method checks only the validity of the service token (UNAUTHENTICATED), but does not check the caller’s authority for the administrative operation.',
      exploitation:
        'Any client or secondary service with a valid token calls SetMaintenanceMode(enabled=true) and halts the system.',
      fixNotes:
        'After VerifyServiceToken, always check the caller’s permissions/scopes (PERMISSION_DENIED when lacking rights for the specific RPC).',
      interviewChecklist: [
        'See only the VerifyServiceToken check without a caller permission check',
        'Add a scope/role check returning StatusCode::PERMISSION_DENIED',
      ],
    },
  },
  'c-bfla-embedded-factory-reset-19': {
    title: 'C (Embedded HTTP Daemon): Factory reset without a privilege-level check',
    hints: [
      'The daemon checks sess->is_authenticated, then handles /cgi-bin/status and /cgi-bin/factory_reset.',
      'Is the session’s privilege level (for example, sess->role == ROLE_ADMIN) checked before trigger_factory_reset()?',
      'A regular user (read-only / operator) can invoke factory_reset.',
    ],
    explanation: {
      rootCause:
        'The handler checks only sess->is_authenticated, allowing unprivileged users to invoke the critical operation POST /cgi-bin/factory_reset.',
      exploitation:
        'A user with only status-viewing rights sends POST /cgi-bin/factory_reset and resets the device.',
      fixNotes:
        'Check the session’s role/access level (sess->role == ROLE_ADMIN) before executing privileged management commands.',
      interviewChecklist: [
        'Find the absence of a role check (403) before trigger_factory_reset()',
        'Add a check of sess->role == ROLE_ADMIN',
      ],
    },
  },
  'python-bfla-websocket-ban-20': {
    title: 'Python (WebSocket RPC): Calling an administrative action over WebSocket without a role check',
    hints: [
      'Authentication over WebSocket is performed once at connection time (authenticate_ws_token).',
      'Look at the message dispatcher inside while True: if action == ...',
      'For action == "ban_member" it is not checked whether the user is a moderator or administrator!',
    ],
    explanation: {
      rootCause:
        'In the WebSocket RPC dispatcher, only authentication at handshake is checked, and the privileged action "ban_member" is executed without a user role check.',
      exploitation:
        'A regular chat participant sends JSON {"action": "ban_member", "target_user_id": 1} over the WebSocket and globally bans other users.',
      fixNotes:
        'Authorization must be checked for each individual action/message inside the WebSocket dispatcher (not only at connection).',
      interviewChecklist: [
        'Understand that authentication at the WS handshake is not enough to authorize individual RPC actions',
        'Add a user.is_moderator check in the action == "ban_member" branch',
      ],
    },
  },
  'go-safe-bfla-admin-delete-07': {
    title: 'Go (Gin): Routing administrative user deletion',
    hints: [
      'Which middleware is attached to the /api/v1/admin route group?',
      'Check whether c.Next() can execute if the role is not in allowed.',
      'On a role mismatch, c.AbortWithStatusJSON(403) is called, interrupting the handler chain.',
    ],
    explanation: {
      rootCause:
        'This code is SAFE against BFLA (provided that authMw sets auth_role from a verified JWT/session signature).',
      exploitation:
        'A regular user with the buyer or user role gets 403 Forbidden in RequireRole and never reaches the SoftDelete handler.',
      fixNotes:
        "When reviewing Gin middleware, always check whether c.Abort... + return is used on access denial.",
      interviewChecklist: [
        'Confirm the presence of RequireRole on the route group',
        'Note the correct use of c.AbortWithStatusJSON + return',
      ],
    },
  },
}
export default map