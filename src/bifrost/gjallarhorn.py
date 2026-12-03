"""Gjallarhorn: Heimdall's horn. When it sounds, everyone in Asgard hears it.

Turns every critical finding into an incident note written the way the Norns weave fate:
  Urðr      what happened      (facts, when it was detected, by what)
  Verðandi  what is happening  (impact on patient care, current state, who is on it)
  Skuld     what comes next    (actions, owner, when the next update goes out, when to escalate)
A note like this is what you send the hospital and your manager in the first 15 minutes.
"""

from __future__ import annotations

from .common import Realms, banner, c, iso, now

PLAYBOOK = {
    "disk": (
        "The image cache drive is almost full. New studies routed to this node will fail to store, "
        "and the load balancer probe only checks the TCP port, so it keeps sending traffic.",
        ["Drain the node from lb-pacs-internal so no new studies land there.",
         "Purge the viewer cache older than 7 days (images are safe in blob storage).",
         "Expand the managed disk (az disk update --size-gb) if the purge is not enough.",
         "Add an Azure Monitor alert at 15% free so this pages before it hurts."],
    ),
    "heartbeat": (
        "The server stopped reporting. It may be down or just its monitoring agent.",
        ["Check boot diagnostics and VM status in the portal.", "Restart the Azure Monitor Agent, or the VM if it hangs.",
         "Confirm the load balancer took it out of rotation."],
    ),
    "cert": (
        "When the certificate expires, scanners using DICOM TLS will be refused and studies will queue at the hospital.",
        ["Renew in Key Vault (or let auto-renew run) and deploy to the server.",
         "Send a test study with TLS from the hospital side.", "Add certificate expiry to the monthly checklist."],
    ),
    "ag": (
        "SQL Server AlwaysOn is not synchronised, so a failover now could lose data.",
        ["Check the AG dashboard and the SQL error log on both replicas.", "Do not fail over until SYNCHRONIZED.",
         "Escalate to the DBA on-call if it does not recover in 15 minutes."],
    ),
    "vpn": (
        "The hospital cannot reach the cloud PACS: no new images, no priors for radiologists.",
        ["Check the tunnel on both sides (az network vpn-connection show).", "Call the hospital network team.",
         "Escalate to Microsoft support at Severity A if the Azure gateway is at fault."],
    ),
    "echo": (
        "The DICOM gateway is not answering. Scanners cannot send images.",
        ["Restart the gateway service.", "Check the NSG and the load balancer probe.", "Confirm with C-ECHO from the hospital."],
    ),
    "backup": (
        "There is no recent restore point. If storage fails now, recent studies are lost.",
        ["Run a backup now and verify it.", "Find out why the scheduled job did not run."],
    ),
    "security": (
        "A production resource that holds or protects patient data is exposed. No impact on care yet, "
        "but this is a reportable risk until closed.",
        ["Apply the fix from heimdall-fixes.ps1 under an emergency change.",
         "Check sign-in and activity logs for use of the exposure while it was open.",
         "Tell the security officer; decide with them whether privacy notification rules apply."],
    ),
}


def sound(r: Realms, ravens_report: dict, heimdall_report: dict, quiet: bool = False) -> list[dict]:
    alerts = [
        {"source": f"{x['raven']} (Azure Monitor)" if x["raven"] == "Muninn" else "Huginn (live check)",
         "kind": x["kind"], "target": x["target"], "what": f"{x['check']} at {x['detail']}"}
        for x in ravens_report["checks"] if x["status"] == "critical"
    ] + [
        {"source": "Heimdall (security audit)", "kind": "security", "target": f["resource"],
         "what": f"{f['rule']} {f['title']}. {f['detail']}"}
        for f in heimdall_report["findings"] if f["severity"] == "critical"
    ]

    stamp = now()
    for old in r.incidents.glob("INC-*.md"):
        old.unlink()
    incidents = []
    for i, a in enumerate(alerts, 1):
        impact, steps = PLAYBOOK.get(a["kind"], ("Unknown impact; investigate.", ["Investigate.", "Escalate."]))
        inc_id = f"INC-{stamp:%Y%m%d}-{i:02d}"
        priority = "P2" if a["kind"] == "security" else "P1" if a["kind"] in ("vpn", "echo", "ag") else "P2"
        body = "\n".join([
            f"# {inc_id}  [{priority}]  {a['target']}",
            "",
            f"_Sounded by Gjallarhorn at {iso(stamp)}. Source: {a['source']}._",
            "",
            "## Urðr: what happened",
            f"- {a['what']}",
            f"- Detected automatically at {stamp:%H:%M} UTC.",
            "",
            "## Verðandi: what is happening now",
            f"- Impact: {impact}",
            "- Owner: cloud ops on-call (me). Status: investigating.",
            "",
            "## Skuld: what comes next",
            *[f"{n}. {s}" for n, s in enumerate(steps, 1)],
            "",
            f"- Next update to the hospital imaging lead and the cloud operations manager in "
            f"{'30' if priority == 'P1' else '60'} minutes, even if nothing has changed.",
            "- Escalate to the product team / Microsoft if not mitigated within the SLA window.",
            "",
        ])
        path = r.incidents / f"{inc_id}.md"
        path.write_text(body, encoding="utf-8")
        incidents.append({"id": inc_id, "priority": priority, "target": a["target"], "what": a["what"],
                          "source": a["source"], "file": path.name})

    if not quiet:
        banner("GJALLARHORN  sounds", "Every critical becomes an incident note: Urðr, Verðandi, Skuld")
        for inc in incidents:
            print(f"  {c(inc['priority'], 'red')} {inc['id']}  {inc['target']:<20} {c(inc['what'][:60], 'grey')}")
        print(c(f"\n  Notes written to {r.incidents}", "grey"))
    return incidents
