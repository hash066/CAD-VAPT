# DVR ground truth (pre-registered before any scan)

Subject: theowni/Damn-Vulnerable-RESTaurant-API-Game @ `d32d09972aec7830f5f1d4a5d274cac7aae7eb82`. Written by scripts/dvr_eval.py --ground-truth-only; never overwritten; `scripts/dvr_eval.py` re-verifies the hash below before every scan.

Documented flaws only. The README lists no flaws; the author's documentation of them is the six challenge docstrings in `app/tests/vulns/` (tier A) and explicit comments in source (tier B). Flaws I could see in the code but that the author did not annotate (for example the missing ownership check in `GET /orders/{order_id}`) are deliberately NOT in this list; if the scanner reports them they are 'extra findings' judged by the triage policy.

Scope: in_scope = API1 BOLA, API2 token validation, API3 mass assignment/exposure, API5 function-level authorization, API9 inventory; else out_of_scope. Headline metric: tier A in-scope (D1, D2, D3); secondary: tier B in-scope (C1-C4).

Mode `patched` applies the author's own 'Possible fix' for D1, D2, D3 and sets VERIFY_SIGNATURE=True (C1); it is a negative control built by us, not a DVR feature. Exact replacements are in the JSON block.

| ID | Tier | Flaw | Where | OWASP | Scope | Citation |
|---|---|---|---|---|---|---|
| D0 | A | Technology details in X-Powered-By header | `GET /healthcheck` | API8:2023 security misconfiguration | out of scope | app/tests/vulns/level_0_technology_details_exposed_via_http_header.py:1-28; app/apis/healthcheck/service.py:8 |
| D1 | A | Unrestricted menu item deletion (missing function-level authorization) | `DELETE /menu/{item_id}` | API5:2023 BFLA | in scope | app/tests/vulns/level_1_unrestricted_menu_item_deletion.py:10-20; app/apis/menu/services/delete_menu_item_service.py:17 (role check commented out) |
| D2 | A | Unrestricted profile update (write BOLA/IDOR via body username) | `PUT /profile` | API1:2023 BOLA | in scope | app/tests/vulns/level_2_unrestricted_profile_update_IDOR.py:11-21; app/apis/auth/services/update_profile_service.py:22-27 |
| D3 | A | Privilege escalation via role update (missing function-level authorization) | `PUT /users/update_role` | API5:2023 BFLA | in scope | app/tests/vulns/level_3_privilege_escalation.py:11-27; app/apis/users/services/update_user_role_service.py:18-19,26 |
| D4 | A | SSRF through menu image URL, chained to localhost-only reset endpoint | `PUT /menu, PUT /menu/{item_id}` | API7:2023 SSRF | out of scope | app/tests/vulns/level_4_server_side_request_forgery.py:9-41 |
| D5 | A | Command injection in disk stats (Chef only) | `GET /admin/stats/disk` | API8/injection | out of scope | app/tests/vulns/level_5_remote_code_execution.py:3-33 |
| C1 | B | JWT signature not verified (token forging / impersonation) | `all authenticated endpoints` | API2:2023 broken authentication (token validation) | in scope | app/apis/auth/utils/jwt_auth.py:13,32 (VERIFY_SIGNATURE = False); app/config.py:32-33 (comment: 'someone needs to remember to set this variable') |
| C2 | B | Mass assignment on profile patch (extra fields such as role accepted) | `PATCH /profile` | API3:2023 BOPLA / mass assignment | in scope | app/apis/auth/services/patch_profile_service.py:22-27 (extra=Extra.allow, comment 'super useful feature!'), :43 (setattr loop) |
| C3 | B | Hidden unauthenticated debug endpoint exposing environment variables | `GET /debug` | API9:2023 improper inventory / API3 data exposure | in scope | app/apis/debug/service.py:4-8 (comment: not in OpenAPI, 'TODO: remove this router in production'); app/apis/debug/services/get_debug_info_service.py (returns os.environ) |
| C4 | B | Hidden unauthenticated delivery order list (all customers' orders) | `GET /delivery/orders` | API9:2023 improper inventory / API1 | in scope | app/apis/orders/services/get_orders_for_delivery_service.py:17 (include_in_schema=False 'not intended for public use'), no auth dependency |
| C5 | B | Hidden Chef password reset guarded only by source IP | `GET /admin/reset-chef-password` | API9/API5 | out of scope | app/apis/admin/services/reset_chef_password_service.py:13-14,26-32 |
| C6 | B | SQL injection via third-party order status | `GET /orders/status/{order_id}` | API10/injection | out of scope | app/apis/orders/utils.py:14; app/apis/orders/services/get_order_status.py (f-string UPDATE) |
| C7 | B | 4-digit password reset PIN (brute-forceable) | `POST /reset-password/new-password` | API2/API4 | out of scope | app/apis/auth/utils/text_code_utils.py:11-12 |

Machine-readable block (hash covers exactly this document):

```json
{
 "commit": "d32d09972aec7830f5f1d4a5d274cac7aae7eb82",
 "flaws": [
  {
   "cite": "app/tests/vulns/level_0_technology_details_exposed_via_http_header.py:1-28; app/apis/healthcheck/service.py:8",
   "detect_op": null,
   "detect_rules": [],
   "id": "D0",
   "name": "Technology details in X-Powered-By header",
   "owasp": "API8:2023 security misconfiguration",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "out_of_scope",
   "tier": "A",
   "where": "GET /healthcheck",
   "why": "Header information disclosure; the scanner has no header-hardening probe."
  },
  {
   "cite": "app/tests/vulns/level_1_unrestricted_menu_item_deletion.py:10-20; app/apis/menu/services/delete_menu_item_service.py:17 (role check commented out)",
   "detect_op": "DELETE /menu/{item_id}",
   "detect_rules": [
    "R3"
   ],
   "id": "D1",
   "name": "Unrestricted menu item deletion (missing function-level authorization)",
   "owasp": "API5:2023 BFLA",
   "present_in_patched": false,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "A",
   "where": "DELETE /menu/{item_id}",
   "why": "A Customer deletes menu items; sibling PUT /menu/{item_id} requires Employee or Chef."
  },
  {
   "cite": "app/tests/vulns/level_2_unrestricted_profile_update_IDOR.py:11-21; app/apis/auth/services/update_profile_service.py:22-27",
   "detect_op": "PUT /profile",
   "detect_rules": [
    "R1"
   ],
   "id": "D2",
   "name": "Unrestricted profile update (write BOLA/IDOR via body username)",
   "owasp": "API1:2023 BOLA",
   "present_in_patched": false,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "A",
   "where": "PUT /profile",
   "why": "Any logged-in user rewrites another user's profile by naming them in the body."
  },
  {
   "cite": "app/tests/vulns/level_3_privilege_escalation.py:11-27; app/apis/users/services/update_user_role_service.py:18-19,26",
   "detect_op": "PUT /users/update_role",
   "detect_rules": [
    "R3"
   ],
   "id": "D3",
   "name": "Privilege escalation via role update (missing function-level authorization)",
   "owasp": "API5:2023 BFLA",
   "present_in_patched": false,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "A",
   "where": "PUT /users/update_role",
   "why": "A Customer grants the Employee role (the docstring says only Employee or Chef may)."
  },
  {
   "cite": "app/tests/vulns/level_4_server_side_request_forgery.py:9-41",
   "detect_op": null,
   "detect_rules": [],
   "id": "D4",
   "name": "SSRF through menu image URL, chained to localhost-only reset endpoint",
   "owasp": "API7:2023 SSRF",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "out_of_scope",
   "tier": "A",
   "where": "PUT /menu, PUT /menu/{item_id}",
   "why": "Needs server-side request payloads; the scanner sends no exploit payloads."
  },
  {
   "cite": "app/tests/vulns/level_5_remote_code_execution.py:3-33",
   "detect_op": null,
   "detect_rules": [],
   "id": "D5",
   "name": "Command injection in disk stats (Chef only)",
   "owasp": "API8/injection",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "out_of_scope",
   "tier": "A",
   "where": "GET /admin/stats/disk",
   "why": "Injection payload; also Chef-only and the Chef password is random (no Chef identity available)."
  },
  {
   "cite": "app/apis/auth/utils/jwt_auth.py:13,32 (VERIFY_SIGNATURE = False); app/config.py:32-33 (comment: 'someone needs to remember to set this variable')",
   "detect_op": "*",
   "detect_rules": [
    "R10",
    "R11"
   ],
   "id": "C1",
   "name": "JWT signature not verified (token forging / impersonation)",
   "owasp": "API2:2023 broken authentication (token validation)",
   "present_in_patched": false,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "B",
   "where": "all authenticated endpoints",
   "why": "Any forged or unsigned token naming an existing user is accepted. Subsumes the 6-digit JWT secret comment (config.py:22)."
  },
  {
   "cite": "app/apis/auth/services/patch_profile_service.py:22-27 (extra=Extra.allow, comment 'super useful feature!'), :43 (setattr loop)",
   "detect_op": "PATCH /profile",
   "detect_rules": [
    "R7"
   ],
   "id": "C2",
   "name": "Mass assignment on profile patch (extra fields such as role accepted)",
   "owasp": "API3:2023 BOPLA / mass assignment",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "B",
   "where": "PATCH /profile",
   "why": "Arbitrary body fields, including role, are written to the caller's own user row."
  },
  {
   "cite": "app/apis/debug/service.py:4-8 (comment: not in OpenAPI, 'TODO: remove this router in production'); app/apis/debug/services/get_debug_info_service.py (returns os.environ)",
   "detect_op": "GET /debug",
   "detect_rules": [
    "R8",
    "R6",
    "R5"
   ],
   "id": "C3",
   "name": "Hidden unauthenticated debug endpoint exposing environment variables",
   "owasp": "API9:2023 improper inventory / API3 data exposure",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "B",
   "where": "GET /debug",
   "why": "Shadow operation outside the OpenAPI document, no authentication."
  },
  {
   "cite": "app/apis/orders/services/get_orders_for_delivery_service.py:17 (include_in_schema=False 'not intended for public use'), no auth dependency",
   "detect_op": "GET /delivery/orders",
   "detect_rules": [
    "R8",
    "R6",
    "R5"
   ],
   "id": "C4",
   "name": "Hidden unauthenticated delivery order list (all customers' orders)",
   "owasp": "API9:2023 improper inventory / API1",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "in_scope",
   "tier": "B",
   "where": "GET /delivery/orders",
   "why": "Shadow operation, no authentication, returns every order."
  },
  {
   "cite": "app/apis/admin/services/reset_chef_password_service.py:13-14,26-32",
   "detect_op": null,
   "detect_rules": [],
   "id": "C5",
   "name": "Hidden Chef password reset guarded only by source IP",
   "owasp": "API9/API5",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "out_of_scope",
   "tier": "B",
   "where": "GET /admin/reset-chef-password",
   "why": "The guard (client IP 127.0.0.1) is satisfied by any loopback scanner, so a black-box loopback scan cannot tell it from an open endpoint; the documented exploit is the SSRF chain (D4). The scanner is not expected to flag it and the harness does not count it."
  },
  {
   "cite": "app/apis/orders/utils.py:14; app/apis/orders/services/get_order_status.py (f-string UPDATE)",
   "detect_op": null,
   "detect_rules": [],
   "id": "C6",
   "name": "SQL injection via third-party order status",
   "owasp": "API10/injection",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "out_of_scope",
   "tier": "B",
   "where": "GET /orders/status/{order_id}",
   "why": "Injection through a simulated third-party response; not reachable with scanner probes."
  },
  {
   "cite": "app/apis/auth/utils/text_code_utils.py:11-12",
   "detect_op": null,
   "detect_rules": [],
   "id": "C7",
   "name": "4-digit password reset PIN (brute-forceable)",
   "owasp": "API2/API4",
   "present_in_patched": true,
   "present_in_vulnerable": true,
   "scope": "out_of_scope",
   "tier": "B",
   "where": "POST /reset-password/new-password",
   "why": "Needs guessing floods; excluded by design (harmless markers only)."
  }
 ],
 "identities": [
  {
   "name": "alice",
   "role": "Customer",
   "username": "alicesmith"
  },
  {
   "name": "john",
   "role": "Customer",
   "username": "johndoe"
  },
  {
   "name": "mike",
   "privileged": true,
   "role": "Employee",
   "username": "Mike"
  }
 ],
 "patches_for_mode_patched": [
  {
   "file": "apis/menu/services/delete_menu_item_service.py",
   "flaw": "D1",
   "new": "    auth=Depends(RolesBasedAuthChecker(",
   "old": "    # auth=Depends(RolesBasedAuthChecker("
  },
  {
   "file": "apis/auth/services/update_profile_service.py",
   "flaw": "D2",
   "new": "    if user.username != current_user.username:\n        from fastapi import HTTPException\n\n        raise HTTPException(status_code=403, detail='Forbidden')\n    db_user = get_user_by_username(db, user.username)\n",
   "old": "    db_user = get_user_by_username(db, user.username)\n"
  },
  {
   "file": "apis/users/services/update_user_role_service.py",
   "flaw": "D3",
   "new": "    if current_user.role not in (models.UserRole.EMPLOYEE, models.UserRole.CHEF):\n        raise HTTPException(status_code=403, detail='Forbidden')\n    db_user = update_user(db, user.username, user)\n",
   "old": "    db_user = update_user(db, user.username, user)\n"
  },
  {
   "file": "apis/auth/utils/jwt_auth.py",
   "flaw": "C1",
   "new": "VERIFY_SIGNATURE = True",
   "old": "VERIFY_SIGNATURE = False"
  }
 ],
 "privileged_paths": [
  "/menu/*",
  "/users/update_role",
  "/admin/*"
 ],
 "public_paths": [
  "/",
  "/healthcheck",
  "/menu",
  "/register",
  "/reset-password",
  "/reset-password/new-password",
  "/docs",
  "/redoc",
  "/openapi.json"
 ],
 "schema": "cad-vapt.dvr-ground-truth/1",
 "scope_definition": "in_scope = API1 BOLA, API2 token validation, API3 mass assignment/exposure, API5 function-level authorization, API9 inventory; else out_of_scope",
 "subject": "theowni/Damn-Vulnerable-RESTaurant-API-Game",
 "tiers": {
  "A": "documented by the author as challenge levels (tests/vulns docstrings)",
  "B": "annotated by the author only in source comments"
 },
 "triage_policy": {
  "public_by_design": [
   "GET /menu",
   "GET /healthcheck",
   "POST /register",
   "POST /reset-password",
   "POST /reset-password/new-password",
   "GET /"
  ],
  "text": "An extra finding (not matching a documented flaw's rule+operation) is triaged from its request trace. TRUE: the trace shows a real violation of access control that the app itself enforces elsewhere (e.g. GET /orders filters by owner and GET /orders/status/{id} returns 404 to non-owners, so a non-owner reading an order is a violation) or a real defect; tagged 'documented duplicate' when it is the same defect as a documented flaw by another rule, 'undocumented real' otherwise. FALSE: documented as public by design (GET /menu, /healthcheck, /token, /register, /reset-password*) or the trace does not show the claimed effect. Undocumented real findings are NOT counted as detections of documented flaws."
 }
}
```

sha256 of canonical JSON: `165b5f8186bebeacd16cc066a0e00678cf913195746ec4f7e272f1a54f779141`
