"""R7's controls: an AI agent's identity, prompt-injected. SCP 08 (keyed on the agent tag),
MUN-16 (keyed on the /agent/ path), and Frigg treating the agent as an entry anyone can steer."""

from bifrost import frigg, gleipnir, muninn, realm
from test_frigg_gleipnir import ACCT, ALLOW, ct, role

AGENT_ROLE = f"arn:aws:iam::{ACCT}:role/agent/support-agent"
AGENT_TAGS = {"workload-type": "ai-agent"}
AGENTCORE_TRUST = {"Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                                  "Action": "sts:AssumeRole"}]}
VAULT_OBJ = f"arn:aws:s3:::{realm.VAULT_BUCKET}/app/*"


def agent_call(event_name, issuer=AGENT_ROLE, error=None, **params):
    e = ct(event_name, "s3", issuer, realm.IP_AGENT, key="ASIAAGENT", error=error)
    e["requestParameters"] = params or None
    name = issuer.rsplit("/", 1)[-1]
    e["userIdentity"] = {"type": "AssumedRole", "arn": f"arn:aws:sts::{ACCT}:assumed-role/{name}/runtime",
                         "accessKeyId": "ASIAAGENT", "accountId": ACCT,
                         "sessionContext": {"sessionIssuer": {"type": "Role", "arn": issuer}}}
    return e


def scp08():
    return [s for s in gleipnir.load() if s[0].startswith("08-")]


def test_scp08_stops_an_agent_destroying_data_but_not_its_reads_or_anyone_else():
    tagged = {AGENT_ROLE: AGENT_TAGS}
    delete = agent_call("DeleteObject", bucketName=realm.VAULT_BUCKET, key="app/customers/C-1000.json")
    read = agent_call("GetObject", bucketName=realm.VAULT_BUCKET, key="app/customers/C-1000.json")
    assert not gleipnir.check(gleipnir.to_request(delete, tagged), scp08())
    assert gleipnir.check(gleipnir.to_request(read, tagged), scp08())
    # the same call by an untagged role (Mimir restoring after an incident) is not the SCP's business
    mimir = agent_call("DeleteObject", issuer=f"arn:aws:iam::{ACCT}:role/mimir", bucketName=realm.VAULT_BUCKET, key="x")
    assert gleipnir.check(gleipnir.to_request(mimir, tagged), scp08())


def test_mun16_fires_on_an_agent_deleting_but_not_reading_or_on_other_roles():
    delete = agent_call("DeleteObject", bucketName=realm.VAULT_BUCKET, key="app/customers/C-1000.json")
    assert [a.detection for a in muninn.detect([delete]) if a.detection == "MUN-16"] == ["MUN-16"]
    assert not [a for a in muninn.detect([agent_call("GetObject", bucketName=realm.VAULT_BUCKET)]) if a.detection == "MUN-16"]
    restore = agent_call("DeleteObject", issuer=f"arn:aws:iam::{ACCT}:role/mimir", bucketName=realm.VAULT_BUCKET)
    assert not [a for a in muninn.detect([restore]) if a.detection == "MUN-16"]
    # an attempt the agent wasn't allowed still pages: someone is steering it
    denied = agent_call("PutRolePolicy", error="AccessDenied")
    assert [a for a in muninn.detect([denied]) if a.detection == "MUN-16"]


def _agent():
    r = role("support-agent", AGENTCORE_TRUST, {"tools": ALLOW(["s3:GetObject", "s3:PutObject", "s3:DeleteObject"], VAULT_OBJ)},
             path="/agent/")
    r.tags.update(AGENT_TAGS)
    return r


def test_frigg_treats_an_agent_as_an_entry_anyone_can_steer():
    paths = [p for p in frigg.analyze([_agent()])["paths"] if p["start"] == "support-agent"]
    write = next(p for p in paths if p["sink"] == "vault-write")
    assert write["entry_trust"] == "agent" and write["severity"] == "high"
    assert next(p for p in paths if p["sink"] == "vault-read")["severity"] == "info"  # reading is its job
    # as v5.0 saw it: an ordinary workload with direct access, no finding
    old = [p for p in frigg.analyze([_agent()], rules="v4")["paths"] if p["sink"] == "vault-write"]
    assert old[0]["entry_trust"] == "workload" and old[0]["severity"] == "info"


def test_frigg_applies_tag_keyed_guardrails():
    untagged = _agent()
    untagged.tags.clear()
    assert frigg.Graph([untagged], scps=gleipnir.load()).can(frigg.principals([untagged])[0][0], "s3:DeleteObject",
                                                             f"arn:aws:s3:::{realm.VAULT_BUCKET}/app/x")
    tagged = frigg.principals([_agent()])[0][0]
    assert not frigg.Graph([_agent()], scps=gleipnir.load()).can(tagged, "s3:DeleteObject", f"arn:aws:s3:::{realm.VAULT_BUCKET}/app/x")
