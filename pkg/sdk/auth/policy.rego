package common.auth

import rego.v1

# Decision object returned to the caller.
#
# decision := {
#   "allow": <bool>,
#   "reason": <string>,
#   "picked": <permission object or null>,
#   "picked_score": <number>,
#   "candidates": <array of {permission, score}>,
#   "explain": <object>
# }

# Precedence Rules
# We resolve conflicts using "most specific match wins".
# Specificity scoring:
#   +4 if object_id is specified (non-null)
#   +2 if action_type is specified (non-zero)
#   +1 if resource_type is specified (non-zero)
# Resulting behavior:
#   - object-specific allow beats global deny
#   - object-specific deny beats global allow
# Tie-breaker for the same top score:
#   - explicit deny overrides allow

# Keep these values synchronized with the Go PermissionScopeMode constants.
scope_mode_none := 0
scope_mode_all := 1
scope_mode_only := 2
scope_mode_all_except := 3

# Request Type
request := {
	"resource": input.resource,
	"action": input.action,
	"object_id": object.get(input, "object_id", null),
}

# flatten principal.permissions (map[roleID][]Permission) into one array.
all_permissions := [perm |
	some role_id in object.keys(input.principal.permissions)
	some perm in input.principal.permissions[role_id]
]

# check if permission resource matches request resource
resource_matches(perm_resource, req_resource) if perm_resource == 0

else if perm_resource == req_resource

# check if permission action matches request action
action_matches(perm_action, req_action) if perm_action == 0

else if perm_action == req_action

# check if permission object matches request object
object_matches(perm_object, req_object) if object_id_is_wildcard(perm_object)

else if perm_object == req_object

# else if {
# 	not object_id_is_wildcard(perm_object)
# 	object_id_is_wildcard(req_object)
# }

# function to calculate score for a particular permission
score(p) := (object_points(permission_object_id(p)) + action_points(p.action_type)) + resource_points(p.resource_type)

# object specificity points
object_points(object_id) := 4 if not object_id_is_wildcard(object_id)

# Positively score if the request and permission objects are null
# else := 4 if {
# 	object_id_is_wildcard(object_id)
# 	object_id_is_wildcard(request.object_id)
# }

else := 0

# action specificity points
action_points(action_type) := 2 if action_type != 0

else := 0

# resource specificity points
resource_points(resource_type) := 1 if resource_type != 0

else := 0

# Normalize and score permissions for this operation once. Do NOT filter by
# input.object_id here. scope generation needs all relevant explicit IDs.
operation_candidates := [c |
	some p in all_permissions
	perm := object.union(p, {"object_id": permission_object_id(p)})
	resource_matches(perm.resource_type, request.resource)
	action_matches(perm.action_type, request.action)
	c := {"permission": perm, "score": score(perm)}
]

# Includes both wildcard-object permissions and permissions for this ID.
# Passing null selects only wildcard-object permissions.
candidates_for_object(object_id) := [c |
	some c in operation_candidates
	object_matches(c.permission.object_id, object_id)
]

candidates := candidates_for_object(request.object_id)

# Shared conflict resolution for point decisions AND scope generation.
resolve_candidates(cands) := result if {
	top := top_score(cands)
	top_cands := top_candidates(cands, top)
	top_allows := filter_allow(top_cands)
	top_denies := filter_deny(top_cands)

	result := {
		"allow": top_allows_win(top_allows, top_denies),
		"top": top,
		"top_cands": top_cands,
		"top_allows": top_allows,
		"top_denies": top_denies,
	}
}

# Return an explicit false, not undefined, for a deny/no-match result.
top_allows_win(allows, denies) if {
	count(allows) > 0
	count(denies) == 0
}

else := false

analysis := a if {
	resolved := resolve_candidates(candidates)
	all_allows := filter_allow(candidates)
	all_denies := filter_deny(candidates)

	a := object.union(resolved, {
		"req": request,
		"cands": candidates,
		"best_allow": best_candidate(all_allows),
		"best_deny": best_candidate(all_denies),
	})
}

top_score(cands) := -1 if count(cands) == 0

else := max([c.score | some c in cands])

top_candidates(cands, top) := [c | some c in cands; c.score == top]

filter_allow(cands) := [c | some c in cands; c.permission.is_allowed == true]
filter_deny(cands) := [c | some c in cands; c.permission.is_allowed == false]

best_candidate(cands) := null if count(cands) == 0

else := [c | some c in cands; c.score == top_score(cands)][0]

pick_allow(cands) := [c.permission | some c in cands; c.permission.is_allowed == true][0]
pick_deny(cands) := [c.permission | some c in cands; c.permission.is_allowed == false][0]

# default decision: deny if no candidates
decision := {
	"allow": false,
	"reason": "DENY: no matching permission found",
	"picked": null,
	"picked_score": -1,
	"candidates": [],
	"explain": {"request": analysis.req, "matched_count": 0},
} if {
	analysis.top == -1
}

# deny decision: top deny exists
decision := build_decision(false, analysis, pick_deny(analysis.top_cands)) if {
	analysis.top != -1
	count(analysis.top_denies) > 0
}

# allow decision: top allow exists and no top deny
decision := build_decision(true, analysis, pick_allow(analysis.top_cands)) if {
	analysis.allow == true
}

# function to build the final decision object (and give explanation)
build_decision(allow, a, picked) := {
	"allow": allow,
	"reason": reason_text(allow, a, picked),
	"picked": picked,
	"picked_score": a.top,
	"candidates": a.cands,
	"explain": {
		"request": a.req,
		"matched_count": count(a.cands),
		"top_score": a.top,
		"top_allows_count": count(a.top_allows),
		"top_denies_count": count(a.top_denies),
		"picked": {"permission": picked, "score": a.top},
		"best_allow": a.best_allow,
		"best_deny": a.best_deny,
		"precedence_notes": precedence_notes(a.best_allow, a.best_deny, a.top),
	},
}

# function to build reason text for the decision
reason_text(allow, a, picked) := concat(" ", [
	sprintf(
		"%s: request resource=%v action=%v object_id=%v;",
		[verdict(allow), a.req.resource, a.req.action, a.req.object_id],
	),
	sprintf(
		"matched=%d; top_score=%d; top_allows=%d; top_denies=%d;",
		[count(a.cands), a.top, count(a.top_allows), count(a.top_denies)],
	),
	sprintf("picked_is_allowed=%v.", [picked.is_allowed]),
	concat(" ", precedence_notes(a.best_allow, a.best_deny, a.top)),
])

verdict(allow) := "ALLOW" if allow == true

else := "DENY"

precedence_notes(best_allow, best_deny, top) := array.concat(
	[sprintf("Decision uses most-specific-wins (top_score=%d) with deny-overrides-allow on ties.", [top])],
	conflict_notes(best_allow, best_deny),
)

conflict_notes(best_allow, best_deny) := [] if best_allow == null

else := [] if best_deny == null

else := [sprintf(
	"Ignored deny (score=%d) due to more specific allow (score=%d).",
	[best_deny.score, best_allow.score],
)] if {
	best_allow.score > best_deny.score
}

else := [sprintf(
	"Overrode allow (score=%d) due to more specific deny (score=%d).",
	[best_allow.score, best_deny.score],
)] if {
	best_deny.score > best_allow.score
}

else := [sprintf(
	"Allow/deny tie at score=%d; deny wins ties.",
	[best_allow.score],
)] if {
	best_allow.score == best_deny.score
}

permission_object_id(p) := object.get(p, "object_id", null)

object_id_is_wildcard(object_id) if object_id == null

# ---------------------------------------------------------------------------
# Effective object scope for the requested resource/action pair.
# ---------------------------------------------------------------------------

# What happens to any concrete object with no applicable object-specific rule?
# Resolve wildcard-object permissions using the SAME specificity/tie rules.
scope_baseline := resolve_candidates(candidates_for_object(null))

# A set removes duplicate object IDs across permissions and roles.
scope_object_ids := {object_id |
	some c in operation_candidates
	object_id := c.permission.object_id
	not object_id_is_wildcard(object_id)
}

# Resolve each relevant explicit ID against ALL applicable permissions,
# including wildcard-object permissions. Keep only results that differ from
# the baseline, rules that agree with the baseline need no exception entry.
scope_exception_ids := sort({object_id |
	some object_id in scope_object_ids
	resolved := resolve_candidates(candidates_for_object(object_id))
	resolved.allow != scope_baseline.allow
})

permission_scope := {
	"mode": scope_mode(scope_baseline.allow, scope_exception_ids),
	"object_ids": scope_exception_ids,
}

scope_mode(baseline_allow, ids) := scope_mode_none if {
	baseline_allow == false
	count(ids) == 0
}

else := scope_mode_all if {
	baseline_allow == true
	count(ids) == 0
}

else := scope_mode_only if {
	baseline_allow == false
	count(ids) > 0
}

else := scope_mode_all_except if {
	baseline_allow == true
	count(ids) > 0
}
