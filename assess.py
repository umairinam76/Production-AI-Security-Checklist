"""Offline evidence checklist, not an automated vulnerability scanner or certification."""
import argparse
import json
import sys

CONTROLS={
 "identity":("critical","Enforce identity and tenant boundaries server-side."),
 "least_privilege":("critical","Scope tool permissions; deny unrecognized actions."),
 "write_approval":("critical","Require explicit, scoped approval for consequential writes."),
 "secret_management":("critical","Keep credentials server-side and out of prompts/logs."),
 "data_handling":("high","Classify data, redact sensitive fields and define retention."),
 "prompt_injection":("high","Treat retrieved text as untrusted; test tool misuse."),
 "output_validation":("high","Validate model-derived arguments against typed schemas."),
 "idempotency":("high","Deduplicate side effects and test retry behavior."),
 "monitoring":("high","Record redacted traces and alert on failed or unusual actions."),
 "rollback":("high","Test rollback, fallbacks, incident ownership and recovery."),
 "dependency_inventory":("high","Maintain dependency and cryptographic inventory."),
 "evaluation":("high","Run representative and negative cases before release.")
}

def assess(entries):
    unknown=set(entries)-set(CONTROLS)
    if unknown: raise ValueError(f"unknown controls: {', '.join(sorted(unknown))}")
    gaps=[];verified=0
    for name,(severity,requirement) in CONTROLS.items():
        entry=entries.get(name,{"status":"unknown"})
        status=entry.get("status","unknown")
        if status not in {"verified","gap","unknown"}: raise ValueError(f"invalid status for {name}")
        valid_evidence=all(isinstance(entry.get(k),str) and entry[k].strip() for k in ("evidence","owner","reviewed_on"))
        if status=="verified" and valid_evidence: verified+=1
        else:
            gaps.append({"id":name,"priority":severity,"status":"missing_evidence" if status=="verified" else status,"requirement":requirement})
    return {"verified_count":verified,"control_count":len(CONTROLS),"critical_open":sum(x["priority"]=="critical" for x in gaps),
            "evidence_coverage_pct":round(100*verified/len(CONTROLS),1),"gaps":gaps,
            "note":"Self-reported evidence coverage, not a risk score, security audit, or certification."}

def demo():
    return {"identity":{"status":"verified","evidence":"synthetic cross-tenant integration test","owner":"demo team","reviewed_on":"2026-12-26"},
            "write_approval":{"status":"gap"},"secret_management":{"status":"verified"}}

def self_test():
    r=assess(demo())
    assert r["verified_count"]==1 and r["critical_open"]==3
    assert any(x["status"]=="missing_evidence" for x in r["gaps"])
    assert assess({})["verified_count"]==0
    for data in [{"bogus":{}},{"identity":{"status":"maybe"}}]:
        try: assess(data)
        except ValueError: continue
        raise AssertionError("invalid input accepted")
    print("5 checks passed (synthetic evidence)")

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("json_file",nargs="?");p.add_argument("--demo",action="store_true");p.add_argument("--self-test",action="store_true")
    a=p.parse_args()
    if a.self_test:self_test();return 0
    if not a.json_file and not a.demo:p.error("provide evidence JSON or --demo")
    try:
        if a.demo: entries=demo()
        else:
            with open(a.json_file,encoding="utf-8") as f:entries=json.load(f)
        r=assess(entries);print(json.dumps(r,indent=2))
        return 1 if r["critical_open"] else 0
    except (OSError,ValueError,KeyError,TypeError,AttributeError) as e:print(f"Invalid input: {e}",file=sys.stderr);return 2
if __name__=="__main__":sys.exit(main())
