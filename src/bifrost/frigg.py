"""Frigg: Odin's wife, who knows every fate but speaks none. Attack-path analysis.

Tyr's laws judge one resource at a time. Attackers don't: they chain small,
individually "fine" permissions into a path. Frigg builds the graph of who can
become whom, and asks Forseti (the policy engine) every question along the way:

  entry points   a leaked IAM user key, a GitHub Actions workflow, code running
                 on EC2, or "anyone": a trust policy open to any repo / account
  edges          privilege escalation and lateral movement:
                   writes itself a policy        iam:Put/AttachUserPolicy, iam:Put/AttachRolePolicy
                   rewrites a managed policy     iam:CreatePolicyVersion
                   mints another user's key      iam:CreateAccessKey, iam:Create/UpdateLoginProfile
                   assumes a role                sts:AssumeRole (the trust policy AND identity policy)
                   rewrites a role's trust       iam:UpdateAssumeRolePolicy
                   passes a role to a service    iam:PassRole + whatever makes that service run code as
                                                 it (LAUNCH: 19 services, from EC2 to Bedrock AgentCore)
                   takes over a running workload updates a function's code, runs a command on an
                                                 instance, edits a stack... (TAKEOVER: 15 kinds)
                   joins or re-policies a group  iam:AddUserToGroup, iam:Put/AttachGroupPolicy
                   creates a new identity        iam:CreateRole/CreateUser + a policy, with or
                                                 without the required permissions boundary
                   rewrites a bucket policy      s3:PutBucketPolicy on a crown-jewel bucket hands
                                                 its data to any account the attacker names
  sinks          full admin, read the crown-jewel data, overwrite it (ransomware),
                 delete its KMS key, stop the audit trail

A path that escalates, starts from an untrusted entry, or ends at admin is a
finding. The deploy pipeline is a trusted entry: its reach to the data it deploys
is by design (capped by the boundary and the guardrails), so only its paths to
admin are findings; the rest are listed as its blast radius. Each finding names the policy statement that opened every hop, so the
fix is obvious; the statement shared by the most findings is the choke point.

In industry: PMapper, Cartography, Wiz / Orca "attack paths", IAM Access Analyzer.
"""

from __future__ import annotations

import re
from collections import Counter, deque
from dataclasses import dataclass, field

from . import forseti, realm
from .model import UNKNOWN, Resource

ALLOW_ALL = [{"Effect": "Allow", "Action": "*", "Resource": "*"}]
ADMIN = "ADMIN"
STRANGER = "arn:aws:iam::999999999999:user/stranger"
GITHUB = "token.actions.githubusercontent.com"
ADMIN_PROBES = ["iam:AttachUserPolicy", "iam:CreateRole", "s3:GetObject", "kms:ScheduleKeyDeletion",
                "cloudtrail:StopLogging", "ec2:RunInstances", "organizations:LeaveOrganization"]
# How an AI agent's identity is marked: the tag the guardrails key on (SCP 08), and the IAM path
# Muninn can see in CloudTrail (which doesn't carry principal tags).
AGENT_TAG = ("workload-type", "ai-agent")
AGENT_PATH = "/agent/"


def is_agent(tags: dict, arn: str = "") -> bool:
    return tags.get(AGENT_TAG[0]) == AGENT_TAG[1] or f":role{AGENT_PATH}" in arn


TAKEOVER_TECHNIQUES = {"T1098", "T1578", "T1648", "T1651"}  # hops that take over an existing identity

# --------------------------------------------------------------------------
# What runs code with a role you pass it. Key: the service principal the role must trust
# (what iam:PassedToService is checked against). Value: alternative sets of actions that make
# the service run attacker code as the passed role. Written from AWS's service documentation;
# the pathfinding.cloud ids are where each one is catalogued (Einherjar checks the wiring).
# --------------------------------------------------------------------------
LAUNCH: dict[str, list[list[str]]] = {
    "ec2.amazonaws.com": [["ec2:RunInstances"], ["ec2:RequestSpotInstances"],          # ec2-001, ec2-003
                          ["elasticmapreduce:RunJobFlow"],                             # emr-001 (instance profile)
                          ["gamelift:CreateBuild", "gamelift:CreateFleet", "gamelift:RequestUploadCredentials"],
                          ["imagebuilder:CreateComponent", "imagebuilder:CreateImageRecipe",
                           "imagebuilder:CreateInfrastructureConfiguration", "imagebuilder:CreateImage"]],
    "lambda.amazonaws.com": [["lambda:CreateFunction", "lambda:InvokeFunction"],          # lambda-001
                             ["lambda:CreateFunction", "lambda:CreateEventSourceMapping"],  # lambda-002
                             ["lambda:CreateFunction", "lambda:AddPermission"]],            # lambda-006
    "ecs-tasks.amazonaws.com": [["ecs:RunTask"], ["ecs:StartTask"],                        # ecs-008, ecs-009
                                ["ecs:RegisterTaskDefinition", "ecs:CreateService"],       # ecs-003
                                ["batch:RegisterJobDefinition", "batch:SubmitJob"]],       # batch job role
    "batch.amazonaws.com": [["batch:RegisterJobDefinition", "batch:SubmitJob"]],          # batch-001
    "glue.amazonaws.com": [["glue:CreateDevEndpoint"], ["glue:CreateJob", "glue:StartJobRun"],
                           ["glue:CreateJob", "glue:CreateTrigger"], ["glue:UpdateJob", "glue:StartJobRun"],
                           ["glue:UpdateJob", "glue:CreateTrigger"], ["glue:CreateSession", "glue:RunStatement"]],
    "sagemaker.amazonaws.com": [["sagemaker:CreateNotebookInstance"], ["sagemaker:CreateTrainingJob"],
                                ["sagemaker:CreateProcessingJob"]],
    "cloudformation.amazonaws.com": [["cloudformation:CreateStack"],
                                     ["cloudformation:CreateStackSet", "cloudformation:CreateStackInstances"],
                                     ["cloudformation:UpdateStackSet"]],
    "codebuild.amazonaws.com": [["codebuild:CreateProject", "codebuild:StartBuild"],
                                ["codebuild:CreateProject", "codebuild:StartBuildBatch"]],
    "states.amazonaws.com": [["states:CreateStateMachine", "states:StartExecution"]],
    "scheduler.amazonaws.com": [["scheduler:CreateSchedule"]],
    "ssm.amazonaws.com": [["ssm:CreateDocument", "ssm:StartAutomationExecution"]],
    "tasks.apprunner.amazonaws.com": [["apprunner:CreateService"]],
    "bedrock-agentcore.amazonaws.com": [
        ["bedrock-agentcore:CreateCodeInterpreter", "bedrock-agentcore:StartCodeInterpreterSession",
         "bedrock-agentcore:InvokeCodeInterpreter"],
        ["bedrock-agentcore:CreateAgentRuntime", "bedrock-agentcore:CreateAgentRuntimeEndpoint",
         "bedrock-agentcore:CreateWorkloadIdentity", "bedrock-agentcore:InvokeAgentRuntimeCommand"],
        ["bedrock-agentcore:CreateBrowser", "bedrock-agentcore:StartBrowserSession",
         "bedrock-agentcore:ConnectBrowserAutomationStream"]],
    "datapipeline.amazonaws.com": [["datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition",
                                    "datapipeline:ActivatePipeline"]],
    "emr-serverless.amazonaws.com": [["emr-serverless:CreateApplication", "emr-serverless:StartJobRun"]],
    "kinesisanalytics.amazonaws.com": [["kinesisanalytics:CreateApplication", "kinesisanalytics:StartApplication"]],
    "omics.amazonaws.com": [["omics:CreateWorkflow", "omics:StartRun", "s3:GetObject"]],
    "braket.amazonaws.com": [["braket:CreateJob"]],
    # an identity pool hands its role to anyone who asks (unauthenticated access), via web identity
    "cognito-identity.amazonaws.com": [["cognito-identity:SetIdentityPoolRoles"]],
}
WEB_IDENTITY = {"cognito-identity.amazonaws.com"}

# Workloads already running as a role, and the ways to make them run your code (or hand you a shell).
TAKEOVER: dict[str, tuple[str, list[list[str]]]] = {
    "lambda:function": ("T1648", [["lambda:UpdateFunctionCode"]]),
    "ec2:instance": ("T1651", [["ssm:SendCommand"], ["ssm:StartSession"],
                               ["ec2-instance-connect:SendSSHPublicKey", "ec2:DescribeInstances"],
                               ["ec2:ModifyInstanceAttribute", "ec2:StopInstances", "ec2:StartInstances"]]),
    "ec2:launch-template": ("T1578", [["ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate"]]),
    "codedeploy:deployment-group": ("T1651", [["codedeploy:CreateDeployment", "codedeploy:RegisterApplicationRevision",
                                               "codedeploy:GetDeploymentConfig"]]),
    "ecs:task": ("T1651", [["ecs:ExecuteCommand", "ecs:DescribeTasks"]]),
    "codebuild:project": ("T1578", [["codebuild:StartBuild"], ["codebuild:StartBuildBatch"]]),
    "glue:devendpoint": ("T1578", [["glue:UpdateDevEndpoint"]]),
    "sagemaker:notebook": ("T1578", [["sagemaker:CreatePresignedNotebookInstanceUrl"],
                                     ["sagemaker:CreateNotebookInstanceLifecycleConfig", "sagemaker:StopNotebookInstance",
                                      "sagemaker:UpdateNotebookInstance", "sagemaker:StartNotebookInstance"]]),
    "cloudformation:stack": ("T1578", [["cloudformation:UpdateStack"],
                                       ["cloudformation:CreateChangeSet", "cloudformation:ExecuteChangeSet"]]),
    "states:statemachine": ("T1648", [["states:UpdateStateMachine", "states:StartExecution"]]),
    "apprunner:service": ("T1578", [["apprunner:UpdateService"]]),
    "batch:job-definition": ("T1578", [["batch:SubmitJob"]]),
    "bedrock-agentcore:code-interpreter": ("T1648", [["bedrock-agentcore:StartCodeInterpreterSession",
                                                      "bedrock-agentcore:InvokeCodeInterpreter"]]),
    "bedrock-agentcore:runtime": ("T1648", [["bedrock-agentcore:InvokeAgentRuntimeCommand"],
                                            ["bedrock-agentcore:InvokeAgentRuntimeCommandShell"]]),
    "bedrock-agentcore:browser": ("T1648", [["bedrock-agentcore:StartBrowserSession",
                                             "bedrock-agentcore:ConnectBrowserAutomationStream"]]),
}
BASE_CONTEXT = {"aws:SecureTransport": "true", "aws:RequestedRegion": realm.REGION}


@dataclass
class Principal:
    id: str                         # ARN, or a virtual id ("new role capped by …")
    name: str
    kind: str                       # user | role | virtual
    policies: list = field(default_factory=list)   # [(label, statements)]
    boundary: list | None = None
    boundary_name: str | None = None
    boundary_arn: str | None = None
    trust: list | None = None
    tags: dict = field(default_factory=dict)
    attached: list = field(default_factory=list)   # customer-managed policy ARNs
    has_keys: bool = True
    keys: int = 1                   # active access keys (IAM allows two)
    login: bool | None = None       # has a console password (None: unknown)
    groups: list = field(default_factory=list)     # group names

    @property
    def break_glass(self) -> bool:
        return self.tags.get("access-tier") == "break-glass"

    @property
    def agent(self) -> bool:
        """An AI agent's identity: whoever can put text in front of the agent can steer what it does."""
        return is_agent(self.tags, self.id)


@dataclass
class Sink:
    id: str
    title: str
    action: str
    resource: str
    resource_policy: list | None = None
    severity: str = "high"


# --------------------------------------------------------------------------
# Building the graph
# --------------------------------------------------------------------------

def arn_of(r: Resource) -> str:
    if r.address.startswith("arn:"):
        return r.address
    kind = "user" if r.kind == "iam_user" else "role"
    return f"arn:aws:iam::{realm.ACCOUNT_ID}:{kind}{r.props.get('path') or '/'}{r.name}"


def _policies(r: Resource, owner: str) -> list[tuple[str, list]]:
    pols = [(f"{owner}: inline policy '{n}'", s) for n, s in r.props.get("inline", {}).items()]
    return pols + [(f"{owner}: managed policy {a['arn']}", a["statements"]) for a in r.props.get("attached", [])]


def groups(resources: list[Resource]) -> dict[str, Resource]:
    return {r.name: r for r in resources if r.kind == "iam_group"}


def group_arn(g: Resource) -> str:
    return g.address if g.address.startswith("arn:") else f"arn:aws:iam::{realm.ACCOUNT_ID}:group{g.props.get('path') or '/'}{g.name}"


def workload_arn(w: Resource) -> str:
    """The workload's ARN (a planned one has none yet: built from its service, kind and name)."""
    if w.address.startswith("arn:"):
        return w.address
    service = w.props["type"].split(":")[0]
    return f"arn:aws:{service}:{realm.REGION}:{realm.ACCOUNT_ID}:{w.props['type'].split(':')[1]}/{w.name}"


def principals(resources: list[Resource]) -> tuple[list[Principal], list[str]]:
    """IAM users and roles from the Resource model. Returns (principals, not_evaluable).
    A user's policies include its groups' (what AWS evaluates)."""
    out, unknown = [], []
    by_group = groups(resources)
    for r in resources:
        if r.kind not in ("iam_user", "iam_role"):
            continue
        pols = _policies(r, r.name)
        for g in r.props.get("groups") or []:
            if g in by_group:
                pols += _policies(by_group[g], f"{r.name} via group {g}")
        boundary, trust = r.props.get("boundary"), r.props.get("trust")
        if any(s is UNKNOWN or s is None for _, s in pols) or boundary is UNKNOWN or trust is UNKNOWN:
            unknown.append(r.label)
            pols = [(label, s) for label, s in pols if isinstance(s, list)]
        keys = r.props.get("access_keys")
        b_arn = r.props.get("boundary_arn")
        out.append(Principal(
            id=arn_of(r), name=r.name, kind="user" if r.kind == "iam_user" else "role",
            policies=pols, boundary=boundary if isinstance(boundary, list) else None,
            boundary_name=b_arn.rsplit("/", 1)[-1] if b_arn else None, boundary_arn=b_arn,
            trust=trust if isinstance(trust, list) else None, tags=r.tags,
            attached=[a["arn"] for a in r.props.get("attached", []) if a.get("arn") and ":aws:policy/" not in a["arn"]],
            has_keys=keys is None or any(k["status"] == "Active" for k in keys),
            keys=1 if keys is None else sum(k["status"] == "Active" for k in keys),
            login=r.props.get("login_profile"), groups=list(r.props.get("groups") or []),
        ))
    return out, unknown


class Graph:
    def __init__(self, resources: list[Resource], sinks: list[Sink] | None = None, repo: str = "danielguillaumont/bifrost",
                 scps: list | None = None, rules: str = "v6", rcps: list | None = None):
        # Older rulesets reproduce what shipped, so Ragnarök can score old against new on one trail:
        #   v3  no bucket-policy edge, no alarm sink, a hop only escalates if it escapes a boundary
        #   v4  Frigg as released in v4.0 and v5.0
        #   v6  + 19 services a role can be passed to, workload takeovers, groups, AI-agent entries
        self.v4 = rules != "v3"
        self.v6 = rules not in ("v3", "v4")
        self.rcps = rcps or []
        self.scps = None if scps is None else [("FullAWSAccess", ALLOW_ALL), *scps]
        self.principals, self.not_evaluable = principals(resources)
        self.by_id = {p.id: p for p in self.principals}
        self.sinks = sinks if sinks is not None else default_sinks(resources, alarms=self.v4)
        self._direct: dict[str, set] = {}
        self.repo = repo
        self.boundaries = {p.boundary_name: (p.boundary_arn, p.boundary) for p in self.principals if p.boundary_name and p.boundary}
        self.virtual: dict[str, Principal] = {}
        self.groups = groups(resources)
        self.workloads = [r for r in resources if r.kind == "workload" and r.props.get("role") in self.by_id]
        self._trusts: dict[tuple[str, str], bool] = {}

    # -- one question to Forseti ------------------------------------------
    def can(self, p: Principal, action: str, resource: str = "*", ctx: dict | None = None,
            resource_policy: list | None = None) -> forseti.Decision:
        # ABAC: the principal's tags are request context (aws:PrincipalTag/...), so tag-keyed SCPs apply
        tags = {f"aws:PrincipalTag/{k}": v for k, v in p.tags.items()} if self.v6 else {}
        req = forseti.Request(p.id, action, resource, {**BASE_CONTEXT, **tags, **(ctx or {})})
        return forseti.evaluate(req, identity=p.policies, boundary=p.boundary, scps=self.scps,
                                resource=[("resource policy", resource_policy)] if resource_policy else ())

    def is_admin(self, p: Principal) -> bool:
        return all(self.can(p, a) for a in ADMIN_PROBES)

    def _bounded(self, boundary_name: str | None) -> str:
        """The node 'an identity with any policy, capped by this boundary' (or ADMIN if none)."""
        if not boundary_name or boundary_name not in self.boundaries:
            return ADMIN
        vid = f"virtual:{boundary_name}"
        if vid not in self.virtual:
            self.virtual[vid] = Principal(vid, f"any identity capped by {boundary_name}", "virtual",
                                          [("(attacker's own policy)", ALLOW_ALL)], self.boundaries[boundary_name][1],
                                          boundary_name, self.boundaries[boundary_name][0])
        return vid

    def _outsider(self, bucket: str) -> str:
        """The node 'an account the attacker controls, named in a rewritten bucket policy'."""
        vid = f"virtual:outsider:{bucket}"
        if vid not in self.virtual:
            self.virtual[vid] = Principal(vid, f"an outside account (via {bucket}'s policy)", "virtual",
                                          [("(rewritten bucket policy)", [{"Effect": "Allow", "Action": "s3:*", "Resource": [
                                              f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"]}])])
        return vid

    def _joined(self, p: Principal, group: str) -> str:
        """The node 'p, after adding itself to this group'."""
        vid = f"virtual:group:{group}:{p.id}"
        if vid not in self.virtual:
            g = self.groups[group]
            self.virtual[vid] = Principal(vid, f"{p.name} in group {group}", "virtual",
                                          p.policies + _policies(g, f"group {group}"), p.boundary, p.boundary_name, p.boundary_arn)
        return vid

    def trusts(self, role: Principal, svc: str) -> bool:
        """Will this role let the service assume it (the half of PassRole the trust policy decides)?"""
        key = (role.id, svc)
        if key not in self._trusts:
            action = "sts:AssumeRoleWithWebIdentity" if svc in WEB_IDENTITY else "sts:AssumeRole"
            self._trusts[key] = bool(role.trust) and bool(forseti.evaluate(forseti.Request(svc, action, role.id),
                                                                           resource=[("trust", role.trust)]))
        return self._trusts[key]

    def can_create(self, p: Principal, action: str) -> forseti.Decision:
        """Allowed on some resource the attacker gets to name? A new function, stack or job has no ARN
        yet: least-privilege policies scope it (function:app-*), and the attacker just picks a name
        that fits. So try '*' and one name inside every resource pattern p's policies allow it on."""
        d = self.can(p, action)
        if d:
            return d
        for _, doc in p.policies:
            for st in forseti.statements(doc):
                if st.get("Effect") != "Allow" or not any(forseti._glob(a, action, ignore_case=True)
                                                          for a in forseti._as_list(st.get("Action"))):
                    continue
                for pattern in forseti._as_list(st.get("Resource")):
                    named = _name_in(str(pattern))
                    if named:
                        d = self.can(p, action, named)
                        if d:
                            return d
        return d

    def _first(self, p: Principal, options: list[list[str]], resource: str | None = None) -> tuple[list[str], list] | None:
        """The first set of actions p is allowed every one of: (the actions, their decisions), or None.
        No resource: the actions create something new (see can_create)."""
        for actions in options:
            ds = [self.can(p, a, resource) if resource else self.can_create(p, a) for a in actions]
            if all(ds):
                return actions, ds
        return None

    # -- edges --------------------------------------------------------------
    def edges_from(self, p: Principal) -> list[dict]:
        if p.kind == "virtual":
            return []
        out = []

        def edge(to, via, technique, decisions, escalation=True):
            grants = [d.statement for d in decisions if d.statement]
            out.append({"to": to, "via": via, "technique": technique, "grant": " + ".join(dict.fromkeys(grants)),
                        "escalation": escalation})

        def on(t: Principal) -> dict:
            # IAM actions on an existing identity see its current boundary as iam:PermissionsBoundary
            return {"iam:PermissionsBoundary": t.boundary_arn} if t.boundary_arn else {}

        # 1. Write itself a policy (inline or attach).
        self_actions = ("iam:PutUserPolicy", "iam:AttachUserPolicy") if p.kind == "user" else ("iam:PutRolePolicy", "iam:AttachRolePolicy")
        for action in self_actions:
            d = self.can(p, action, p.id, on(p))
            if d:
                edge(self._bounded(p.boundary_name), f"{action} on itself", "T1098.003", [d])
                break
        # 2. Rewrite a customer-managed policy it already has.
        for arn in p.attached:
            d = self.can(p, "iam:CreatePolicyVersion", arn)
            if d:
                edge(self._bounded(p.boundary_name), f"iam:CreatePolicyVersion on {arn.rsplit('/', 1)[-1]}", "T1098.003", [d])
                break
        if self.v6:
            # 2b. Re-policy a group it is in (every member gets the policy, itself included).
            for g in p.groups:
                if g in self.groups:
                    d = self.can(p, "iam:AttachGroupPolicy", group_arn(self.groups[g])) or \
                        self.can(p, "iam:PutGroupPolicy", group_arn(self.groups[g]))
                    if d:
                        edge(self._bounded(p.boundary_name), f"iam:Put/AttachGroupPolicy on its group {g}", "T1098.003", [d])
                        break
            # 2c. Add itself to a group that can do more.
            if p.kind == "user":
                for g, res in self.groups.items():
                    if g in p.groups:
                        continue
                    d = self.can(p, "iam:AddUserToGroup", group_arn(res))
                    if d and (res.props.get("inline") or res.props.get("attached")):
                        edge(self._joined(p, g), f"iam:AddUserToGroup {g}", "T1098", [d])

        for t in self.principals:
            if t.id == p.id:
                continue
            if t.kind == "user":
                # 3. Mint credentials for another user (and optionally re-policy it first).
                for action in ("iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"):
                    if self.v6 and ((action == "iam:CreateLoginProfile" and t.login is True)
                                    or (action == "iam:UpdateLoginProfile" and t.login is False)):
                        continue  # a user has at most one console password
                    d = self.can(p, action, t.id, on(t))
                    if d and self.v6 and action == "iam:CreateAccessKey" and t.keys >= 2:
                        # IAM allows two keys: with both in use, one has to be deleted first
                        rm = self.can(p, "iam:DeleteAccessKey", t.id, on(t))
                        d = forseti.Decision(True, d.effect, d.reason, d.statement) if rm else None
                    if d:
                        edge(t.id, f"{action} for {t.name}", "T1098.001", [d])
                        put = self.can(p, "iam:PutUserPolicy", t.id, on(t)) or self.can(p, "iam:AttachUserPolicy", t.id, on(t)) \
                            or (self.v6 and self._rewrites_policy(p, t))
                        if put:
                            edge(self._bounded(t.boundary_name), f"re-policies {t.name}, then {action}", "T1098.003", [put, d])
                        break
            else:
                # 4. Assume the role: its trust policy AND (unless it names us) our identity policy.
                d = forseti.evaluate(forseti.Request(p.id, "sts:AssumeRole", t.id, dict(BASE_CONTEXT)),
                                     identity=p.policies, boundary=p.boundary, scps=self.scps,
                                     resource=[(f"{t.name}: trust policy", t.trust)] if t.trust else ())
                if d:
                    edge(t.id, f"sts:AssumeRole into {t.name}", "T1078.004", [d], escalation=False)
                put = self.can(p, "iam:PutRolePolicy", t.id, on(t)) or self.can(p, "iam:AttachRolePolicy", t.id, on(t)) \
                    or (self.v6 and self._rewrites_policy(p, t))
                u = self.can(p, "iam:UpdateAssumeRolePolicy", t.id, on(t))
                if put and (d or u):
                    edge(self._bounded(t.boundary_name), f"re-policies {t.name}, then assumes it", "T1098.003",
                         [put, d or u], escalation=not t.boundary_arn)
                # 5. Rewrite its trust policy to trust us.
                if u:
                    edge(t.id, f"iam:UpdateAssumeRolePolicy on {t.name}", "T1098", [u], escalation=not t.boundary_arn)
                # 6. Pass it to a service that will run our code as it.
                if self.v6:
                    for svc, options in LAUNCH.items():
                        if not self.trusts(t, svc):
                            continue
                        pr = self.can(p, "iam:PassRole", t.id, {"iam:PassedToService": svc})
                        runs = self._first(p, options) if pr else None
                        if runs:
                            actions, ds = runs
                            edge(t.id, f"iam:PassRole {t.name} to {svc.split('.amazonaws')[0]}, then {_names(actions)}",
                                 "T1578", [pr, *ds], escalation=not t.boundary_arn)
                            break
                    continue
                pr = self.can(p, "iam:PassRole", t.id, {"iam:PassedToService": "ec2.amazonaws.com"})
                if pr:
                    for svc, launch in (("ec2.amazonaws.com", ["ec2:RunInstances"]),
                                        ("lambda.amazonaws.com", ["lambda:CreateFunction", "lambda:InvokeFunction"])):
                        trusts = t.trust and forseti.evaluate(forseti.Request(svc, "sts:AssumeRole", t.id),
                                                              resource=[("trust", t.trust)])
                        runs = [self.can(p, a) for a in launch]
                        if trusts and all(runs):
                            edge(t.id, f"iam:PassRole {t.name} to {svc.split('.')[0]}", "T1578", [pr, *runs],
                                 escalation=not t.boundary_arn)
                            break

        # 6b. Take over a workload that already runs as a role.
        if self.v6:
            for w in self.workloads:
                role = self.by_id[w.props["role"]]
                if role.id == p.id or w.props.get("type") not in TAKEOVER:
                    continue
                technique, options = TAKEOVER[w.props["type"]]
                runs = self._first(p, options, workload_arn(w))
                if runs:
                    actions, ds = runs
                    edge(role.id, f"{_names(actions)} on {w.props['type']} {w.name} (runs as {role.name})",
                         technique, ds, escalation=not role.boundary_arn)

        # 7. Rewrite a crown-jewel bucket's policy: its data now belongs to whoever the attacker names.
        for bucket in sorted({s.resource.split(":::", 1)[1].split("/", 1)[0] for s in self.sinks
                              if s.resource.startswith("arn:aws:s3:::") and self.v4}):
            d = self.can(p, "s3:PutBucketPolicy", f"arn:aws:s3:::{bucket}")
            if d:
                edge(self._outsider(bucket), f"s3:PutBucketPolicy on {bucket} (grants an outside account)", "T1537", [d])

        # 8. Create a brand-new identity: unbounded (= admin) or capped by a required boundary.
        for kind, create, put, cred in (("role", "iam:CreateRole", "iam:PutRolePolicy", None),
                                        ("user", "iam:CreateUser", "iam:PutUserPolicy", "iam:CreateAccessKey")):
            paths = sorted({x.id.split(f":{kind}", 1)[-1].rsplit("/", 1)[0] + "/" for x in self.principals
                            if x.kind == kind} | {"/"})
            actions = (create, put) + ((cred,) if cred else ())
            options = [(None, {})] + [(b, {"iam:PermissionsBoundary": arn}) for b, (arn, _) in self.boundaries.items()]
            for b, ctx in options:
                path = next((pa for pa in paths if all(self.can(p, a, f"arn:aws:iam::{realm.ACCOUNT_ID}:{kind}{pa}frigg-new", ctx)
                                                        for a in actions)), None)
                if path:
                    ds = [self.can(p, a, f"arn:aws:iam::{realm.ACCOUNT_ID}:{kind}{path}frigg-new", ctx) for a in actions]
                    label = f"{create} at {path} " + (f"(boundary {b} required)" if b else "with no boundary")
                    edge(self._bounded(b), label, "T1136.003", ds, escalation=b is None)
                    break
        return out

    def _rewrites_policy(self, p: Principal, t: Principal) -> forseti.Decision | None:
        """A new default version of a customer-managed policy the target already has."""
        for arn in t.attached:
            d = self.can(p, "iam:CreatePolicyVersion", arn)
            if d:
                return d
        return None

    # -- entries ------------------------------------------------------------
    def entries(self) -> list[dict]:
        out = []
        for p in self.principals:
            if p.kind == "user":
                if p.has_keys:
                    out.append({"node": p.id, "title": f"whoever holds {p.name}'s access key",
                                "trust": "break-glass" if p.break_glass else "credential"})
                continue
            for st in p.trust or []:
                principal = st.get("Principal") or {}
                for kind, vals in (principal.items() if isinstance(principal, dict) else [("AWS", principal)]):
                    for v in vals if isinstance(vals, list) else [vals]:
                        out += self._entries_for(p, kind, str(v))
        uniq = {}
        for e in out:
            uniq.setdefault((e["node"], e["title"]), e)
        return list(uniq.values())

    def _entries_for(self, role: Principal, kind: str, value: str) -> list[dict]:
        trust = [(f"{role.name}: trust policy", role.trust)]
        if kind == "AWS" and value == "*":
            d = forseti.evaluate(forseti.Request(STRANGER, "sts:AssumeRole", role.id), identity=[ALLOW_ALL], resource=trust)
            return [{"node": role.id, "title": "any AWS account on the internet", "trust": "untrusted", "grant": d.statement}] if d else []
        if kind == "Federated" and GITHUB in value:
            found = []
            for sub, title, level in (("repo:attacker/any-repo:ref:refs/heads/main", "ANY GitHub repository", "untrusted"),
                                      (f"repo:{self.repo}:ref:refs/heads/main", f"GitHub Actions in {self.repo} @ main", "pipeline")):
                ctx = {f"{GITHUB}:aud": "sts.amazonaws.com", f"{GITHUB}:sub": sub}
                d = forseti.evaluate(forseti.Request(value, "sts:AssumeRoleWithWebIdentity", role.id, ctx), resource=trust)
                if d:
                    found.append({"node": role.id, "title": title, "trust": level, "grant": d.statement})
                    break  # if any repo works, ours does too
            return found
        if kind == "Service":
            d = forseti.evaluate(forseti.Request(value, "sts:AssumeRole", role.id), resource=trust)
            svc = value.split(".")[0].upper() if value.startswith("ec2") else value.split(".")[0]
            if d and self.v6 and role.agent:
                return [{"node": role.id, "title": f"an AI agent on {svc} running as {role.name} (anyone who can prompt it)",
                         "trust": "agent"}]
            return [{"node": role.id, "title": f"code running on {svc} as {role.name}", "trust": "workload"}] if d else []
        return []

    # -- search ---------------------------------------------------------------
    def node(self, nid: str) -> Principal | None:
        return self.by_id.get(nid) or self.virtual.get(nid)

    def reaches(self, nid: str) -> list[tuple[Sink, forseti.Decision]]:
        if nid == ADMIN:
            return []
        p = self.node(nid)
        hits = []
        outsider = nid.startswith("virtual:outsider:")
        for s in self.sinks:
            if outsider:
                # the attacker replaced the bucket policy, and SCPs don't bind their account; only an RCP does
                ctx = {**BASE_CONTEXT, "aws:ResourceOrgID": realm.ORG_ID, "aws:PrincipalIsAWSService": "false"}
                d = forseti.evaluate(forseti.Request(STRANGER, s.action, s.resource, ctx), identity=p.policies, rcps=self.rcps)
                hits += [(s, d)] if d else []
                continue
            d = self.can(p, s.action, s.resource, resource_policy=s.resource_policy)
            if d:
                hits.append((s, d))
        return hits

    def analyze(self) -> dict:
        adjacency: dict[str, list[dict]] = {}
        frontier = [p.id for p in self.principals]
        while frontier:
            nid = frontier.pop()
            if nid in adjacency or nid == ADMIN:
                continue
            adjacency[nid] = self.edges_from(self.node(nid))
            frontier += [e["to"] for e in adjacency[nid] if e["to"] not in adjacency]
        admin_ids = {nid for nid in adjacency if nid != ADMIN and self.is_admin(self.node(nid))}

        paths = []
        for entry in self.entries():
            # breadth-first: the shortest chain of hops to every node reachable from this entry
            prev: dict[str, tuple[str, dict] | None] = {entry["node"]: None}
            queue = deque([entry["node"]])
            while queue:
                nid = queue.popleft()
                for e in adjacency.get(nid, []):
                    if e["to"] not in prev:
                        prev[e["to"]] = (nid, e)
                        queue.append(e["to"])

            chain = lambda nid, prev=prev: self._chain(prev, nid)  # noqa: E731

            admin_targets = [n for n in prev if n == ADMIN or n in admin_ids]
            if admin_targets:
                target = min(admin_targets, key=lambda n: len(chain(n)))
                paths.append(self._path(entry, chain(target), "full control of the account (admin)", "admin", None))
                continue
            seen_sinks = set()
            for nid in sorted(prev, key=lambda n: len(chain(n))):
                for sink, d in self.reaches(nid):
                    if sink.id in seen_sinks:
                        continue
                    seen_sinks.add(sink.id)
                    paths.append(self._path(entry, chain(nid), sink.title, sink.id, d))

        findings = [p for p in paths if p["severity"] in ("critical", "high")]
        grants = Counter(h["grant"] for f in findings for h in f["hops"] if h["grant"])
        return {
            "principals": len(self.principals),
            "edges": sum(len(v) for v in adjacency.values()),
            "entries": len(self.entries()),
            "paths": paths,
            "findings": findings,
            "choke_points": [{"grant": g, "paths": n} for g, n in grants.most_common(5)],
            "not_evaluable": self.not_evaluable,
        }

    def _chain(self, prev: dict, nid: str) -> list[dict]:
        """Walk the breadth-first parents back from nid to the entry."""
        hops = []
        while prev[nid] is not None:
            parent, e = prev[nid]
            hops.append({"from": self._name(parent), "to": self._name(nid), "via": e["via"],
                         "technique": e["technique"], "grant": e["grant"], "escalation": e["escalation"]})
            nid = parent
        return hops[::-1]

    def _name(self, nid: str) -> str:
        if nid == ADMIN:
            return "ADMIN"
        p = self.node(nid)
        return p.name if p else nid

    def _path(self, entry: dict, hops: list[dict], sink_title: str, sink_id: str, final: forseti.Decision | None) -> dict:
        escalates = any(h["escalation"] for h in hops)
        if self.v4 and not escalates and any(h["technique"] in TAKEOVER_TECHNIQUES for h in hops):
            # taking over an existing identity (rewriting its trust, launching code as it) to reach
            # something the start couldn't reach on its own is an escalation, boundary or not
            if entry["node"] not in self._direct:
                self._direct[entry["node"]] = {sk.id for sk, _ in self.reaches(entry["node"])}
            escalates = sink_id not in self._direct[entry["node"]]
        if entry["trust"] == "break-glass":
            severity = "exception"
        elif sink_id == "admin" or entry["trust"] == "untrusted":
            severity = "critical"
        elif entry["trust"] == "pipeline":
            severity = "info"   # the deployer's by-design reach (see module docstring)
        elif entry["trust"] == "agent" and sink_id != "vault-read":
            # a prompt injection drives the agent: anything destructive it can do, an attacker's text can
            severity = "high"
        elif escalates:
            severity = "high"
        else:
            severity = "info"
        start = self._name(entry["node"])
        steps = [start] + [h["to"] for h in hops]
        steps.append("ADMIN" if sink_id == "admin" else sink_title)
        return {
            "id": "",
            "severity": severity,
            "entry": entry["title"],
            "entry_trust": entry["trust"],
            "start": start,
            "sink": sink_id,
            "sink_title": sink_title,
            "hops": hops,
            "final_grant": final.statement if final else "",
            "summary": " → ".join(dict.fromkeys(steps)),
            "signature": f"{entry['title']}|{'|'.join(h['via'] for h in hops)}|{sink_id}",
        }


def _name_in(pattern: str) -> str | None:
    """A concrete ARN the attacker could create inside this resource pattern, in this account (the
    credentials create things in their own account: a grant on another account's ARNs is no use).
    Any region works unless an SCP says otherwise, which the evaluation then applies."""
    parts = pattern.split(":", 5)
    if len(parts) < 6 or parts[0] != "arn":
        return None
    region, account = parts[3], parts[4]
    if account and not forseti._glob(account, realm.ACCOUNT_ID):
        return None
    parts[3] = realm.REGION if region and not region.strip("*?") else region
    parts[4] = realm.ACCOUNT_ID if account else ""
    parts = [re.sub(r"\$\{[^}]*\}|[*?]", "x", x) for x in parts]
    return ":".join(parts)


def _names(actions: list[str]) -> str:
    return " + ".join(a.split(":", 1)[1] for a in actions)


def default_sinks(resources: list[Resource], alarms: bool = True) -> list[Sink]:
    """The crown jewels: Baldr's vault, its KMS key, the audit trail, and the alarms."""
    bucket = next((r for r in resources if r.kind == "s3_bucket" and r.name == realm.VAULT_BUCKET), None)
    policy = bucket.props.get("policy") if bucket else None
    policy = policy if isinstance(policy, list) else None
    key = next((r for r in resources if r.kind == "kms_key"), None)
    key_arn = key.address if key and key.address.startswith("arn:") else f"arn:aws:kms:{realm.REGION}:{realm.ACCOUNT_ID}:key/asgard"
    trail = next((r for r in resources if r.kind == "cloudtrail"), None)
    trail_arn = trail.address if trail and trail.address.startswith("arn:") else \
        f"arn:aws:cloudtrail:{realm.REGION}:{realm.ACCOUNT_ID}:trail/{realm.TRAIL_NAME}"
    obj = f"arn:aws:s3:::{realm.VAULT_BUCKET}/app/customers/C-1000.json"
    return [
        Sink("vault-read", "read customer records in Baldr's vault", "s3:GetObject", obj, policy),
        Sink("vault-write", "overwrite customer records (ransomware)", "s3:PutObject", obj, policy),
        Sink("key-delete", "schedule deletion of the vault's KMS key", "kms:ScheduleKeyDeletion", key_arn, None, "critical"),
        Sink("audit-off", "stop the audit trail", "cloudtrail:StopLogging", trail_arn, None, "critical"),
    ] + ([Sink("alarms-off", "switch off the real-time security alarms", "events:DisableRule",
               f"arn:aws:events:{realm.REGION}:{realm.ACCOUNT_ID}:rule/muninn-mun-03-admin-granted", None, "critical")]
         if alarms else [])


def analyze(resources: list[Resource], **kw) -> dict:
    report = Graph(resources, **kw).analyze()
    order = {"critical": 0, "high": 1, "info": 2, "exception": 3}
    report["paths"].sort(key=lambda p: (order[p["severity"]], len(p["hops"]), p["entry"]))
    for n, p in enumerate(report["paths"], start=1):
        p["id"] = f"PATH-{n:02d}"
    return report


def new_paths(base: dict, head: dict) -> list[dict]:
    """Findings in `head` that `base` doesn't have: what a pull request opens."""
    known = {p["signature"] for p in base["findings"]}
    return [p for p in head["findings"] if p["signature"] not in known]


def walked(report: dict, trail: list[dict]) -> list[dict]:
    """Which predicted findings did someone actually walk? Matches each hop's
    API call (by the identity that held it) in the audit trail."""
    out = []
    for p in report["findings"]:
        times = []
        for h in p["hops"]:
            call = h["via"].split(" ", 1)[0].split(":")[-1]
            hit = next((e for e in trail if e.get("eventName") == call and not e.get("errorCode")
                        and (e.get("userIdentity") or {}).get("userName") == h["from"]), None)
            if not hit:
                break
            times.append(hit["eventTime"])
        if times and len(times) == len(p["hops"]):
            out.append({"path": p["id"], "summary": p["summary"], "walked_at": times[0]})
    return out
