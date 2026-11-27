"""Business logic mapper: roles, data objects, owner binding, lifecycle."""
import re

ROLE_WORDS = ["admin", "owner", "member", "user", "guest", "superuser", "moderator", "editor", "viewer", "billing"]
OBJECT_WORDS = ["user", "account", "project", "org", "organization", "team", "workspace",
                "file", "document", "token", "invoice", "payment", "subscription", "api-key",
                "key", "secret", "config", "setting", "session", "report", "issue", "comment"]
LIFECYCLE = ["create", "share", "invite", "revoke", "rotate", "delete", "deactivate",
             "reset", "reinstall", "update", "transfer", "publish", "archive"]
ID_RE = re.compile(r"\{[^}]*(id|uuid|slug)[^}]*\}|/(?:users?|projects?|orgs?|teams?|accounts?|files?|tokens?)/[^/\s\"']+", re.I)


def run_business(endpoints, homepage_text, openapi_paths):
    text = (homepage_text or "") + "\n" + "\n".join(endpoints.keys()) + "\n" + "\n".join(openapi_paths or [])
    lowered = text.lower()
    roles = [role for role in ROLE_WORDS if role in lowered]
    objects = [obj for obj in OBJECT_WORDS if obj in lowered]
    lifecycle = [step for step in LIFECYCLE if step in lowered]
    owner_candidates = []
    for path in endpoints.keys():
        if ID_RE.search(path):
            owner_candidates.append(path)
    # Endpoint groups by first path segment.
    groups = {}
    for path in endpoints.keys():
        parts = [p for p in path.split("/") if p]
        group = parts[0] if parts else "/"
        groups[group] = groups.get(group, 0) + 1
    return {
        "roles": roles,
        "data_objects": objects,
        "lifecycle_states": lifecycle,
        "owner_binding_candidates": sorted(set(owner_candidates))[:50],
        "endpoint_groups": dict(sorted(groups.items(), key=lambda item: -item[1])[:20]),
        "notes": [
            "Roles and objects are inferred from endpoint names and page text, not from an authenticated session.",
            "Owner-binding candidates are paths with an ID in the URL. Each one needs a two-account live test to confirm or rule out, which is outside this passive first step.",
            "Lifecycle states are the transitions to test live later: create, share, revoke, rotate, delete.",
        ],
    }
