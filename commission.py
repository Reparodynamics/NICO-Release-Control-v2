"""Non-authoritative controller self-check. No NICO access or release decision."""
import concurrent.futures
import hashlib
import json
import os
import re
import sys
import threading
import urllib.error
import urllib.request

REPO = "Reparodynamics/NICO-Release-Control-v2"
RID = 1510985671
ORG = 373341702
APPROVER = 235159333
ENV = "nico-publisher-admission"
FLOW = ".github/workflows/commission.yml"
SLOT = "commissioning/1953/receipt-v1"
REF = "refs/heads/" + SLOT
PREFIX = "https://api.github.com/repos/" + REPO
GUARD = {"update", "deletion", "non_fast_forward"}


def require(ok):
    if not ok:
        raise ValueError("unverified commissioning evidence")


class Direct(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def api(path, body=None):
    require((path == "" or path.startswith("/")) and ".." not in path)
    if body is not None:
        require(path == "/git/commits" or
                (path == "/git/refs" and body["ref"] == REF))
    request = urllib.request.Request(PREFIX + path,
        data=None if body is None else json.dumps(body).encode(),
        headers={"Authorization": "Bearer " + os.environ["READ_OR_CLAIM"],
                 "Accept": "application/vnd.github+json", "Content-Type": "application/json",
                 "Cache-Control": "no-cache", "X-GitHub-Api-Version": "2022-11-28"})
    try:
        with urllib.request.build_opener(Direct()).open(request, timeout=15) as response:
            require(response.status == (200 if body is None else 201))
            require('rel="next"' not in response.headers.get("Link", ""))
            return json.load(response)
    except urllib.error.HTTPError as exc:
        if (path == "/git/refs" and body is not None and exc.code == 422
                and json.load(exc).get("message", "").rstrip(".") == "Reference already exists"):
            return None
        raise


def fields():
    e = os.environ
    require(e["GITHUB_REPOSITORY"] == REPO and e["GITHUB_REPOSITORY_ID"] == str(RID))
    require(e["GITHUB_REPOSITORY_OWNER_ID"] == str(ORG))
    require(e["GITHUB_ACTOR_ID"] == str(APPROVER) and e["GITHUB_TRIGGERING_ACTOR"] == "BoneManTGRM")
    require(e["GITHUB_EVENT_NAME"] == "workflow_dispatch" and e["GITHUB_RUN_ATTEMPT"] == "1")
    require(e["GITHUB_REF"] == "refs/heads/main" and e["GITHUB_REF_PROTECTED"] == "true")
    require(e["GITHUB_WORKFLOW_REF"] == REPO + "/" + FLOW + "@refs/heads/main")
    sha = e["GITHUB_SHA"]
    require(e["GITHUB_WORKFLOW_SHA"] == sha and re.fullmatch("[a-f0-9]{40}", sha))
    return sha, int(e["GITHUB_RUN_ID"]), e["GITHUB_JOB"]


def inspect(sha, run, phase):
    require(phase in {"preflight", "claim", "readback"})
    project = api("")
    require(project["id"] == RID and project["owner"]["id"] == ORG
            and project["owner"]["type"] == "Organization"
            and project["owner"]["login"] == "Reparodynamics"
            and project["full_name"] == REPO and project["visibility"] == "public"
            and project["default_branch"] == "main" and project["fork"] is False)
    require(api("/git/ref/heads/main")["object"]["sha"] == sha)
    source = api("/git/commits/" + sha)
    require(source["sha"] == sha and source["parents"] == [])
    for branch, expected in (("main", GUARD | {"creation"}), (SLOT, GUARD)):
        rules = api("/rules/branches/" + branch.replace("/", "%2F"))
        require(sorted(r["type"] for r in rules) == sorted(expected))
    path = "/actions/runs/" + str(run)
    current = api(path)
    require(current["id"] == run and current["run_attempt"] == 1
            and current["repository"]["id"] == current["head_repository"]["id"] == RID
            and current["event"] == "workflow_dispatch" and current["path"] == FLOW
            and current["head_branch"] == "main" and current["head_sha"] == sha
            and current["actor"]["id"] == current["triggering_actor"]["id"] == APPROVER
            and current["actor"]["type"] == current["triggering_actor"]["type"] == "User")
    envpath = "/environments/" + ENV
    env = api(envpath)
    require(env["name"] == ENV and env["can_admins_bypass"] is False
            and env["deployment_branch_policy"] == {"custom_branch_policies": True,
                                                    "protected_branches": False})
    checks = env["protection_rules"]
    require(sorted(c["type"] for c in checks) == ["branch_policy", "required_reviewers"])
    reviewers, = [c for c in checks if c["type"] == "required_reviewers"]
    who, = reviewers["reviewers"]
    require(who["type"] == "User" and who["reviewer"]["id"] == APPROVER
            and reviewers["prevent_self_review"] is False)
    policies = api(envpath + "/deployment-branch-policies?per_page=100")
    policy, = policies["branch_policies"]
    require(policies["total_count"] == 1 and policy["type"] == "branch" and policy["name"] == "main")
    reviews = api(path + "/approvals")
    if phase == "preflight":
        require(reviews == [] and api("/git/matching-refs/heads/" + SLOT) == [])
    else:
        review, = reviews
        target, = review["environments"]
        require(review["state"] == "approved" and review["user"]["id"] == APPROVER
                and review["user"]["type"] == "User"
                and target["id"] == env["id"] and target["name"] == ENV)
    return dict(kind="commissioning-only-v1", repository=RID, run=run, attempt=1,
                organization=ORG, approver=APPROVER,
                source=sha, tree=source["tree"]["sha"], slot=REF,
                workflow=current["workflow_id"], suite=current["check_suite_id"],
                environment=env["id"], reviewer_rule=reviewers["id"], branch_policy=policy["id"])


def message(binding, lane):
    return json.dumps(dict(binding, contender=lane), sort_keys=True, separators=(",", ":"))


def lookup(binding):
    head = api("/git/ref/heads/" + SLOT)
    require(head["ref"] == REF and head["object"]["type"] == "commit")
    sha = head["object"]["sha"]
    obj = api("/git/commits/" + sha)
    require(obj["sha"] == sha and obj["tree"]["sha"] == binding["tree"]
            and [p["sha"] for p in obj["parents"]] == [binding["source"]])
    require(obj["message"] in [message(binding, i) for i in (0, 1)])
    return sha, hashlib.sha256(obj["message"].encode()).hexdigest()


def race(binding):
    barrier = threading.Barrier(2, timeout=30)

    def contend(lane):
        commit = api("/git/commits", dict(message=message(binding, lane),
                     tree=binding["tree"], parents=[binding["source"]]))
        sha = commit["sha"]
        barrier.wait()
        row = api("/git/refs", dict(ref=REF, sha=sha))
        if row is None:
            return None
        require(row["ref"] == REF and row["object"]["sha"] == sha)
        return sha

    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        winner, = [s for s in pool.map(contend, (0, 1)) if s is not None]
    require(lookup(binding)[0] == winner)


def main():
    sha, run, phase = fields()
    binding = inspect(sha, run, phase)
    if phase == "claim":
        race(binding)
    if phase != "preflight":
        require(inspect(sha, run, phase) == binding)
        print("Commissioning only. Occupied slot, no further claim permitted.", *lookup(binding))


if __name__ == "__main__":
    try:
        main()
    except Exception:
        sys.exit("Commissioning stopped. Reconcile read-only. No retry or verdict.")
