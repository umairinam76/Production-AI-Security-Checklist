# Production AI Security Checklist

An evidence-based review template and dependency-free Python 3.10+ tool for AI SaaS release discussions. Twelve controls cover identity, tenant separation, permissions, approval, secrets, data handling, prompt injection, argument validation, retries, monitoring, rollback, dependency inventory and evaluations. Author: Umair Inam.

## Run

```bash
python assess.py --self-test
python assess.py --demo
python assess.py evidence.json
```

Example synthetic evidence:
```json
{"identity":{"status":"verified","evidence":"test cross-tenant request is denied","owner":"platform","reviewed_on":"2026-12-26"},"write_approval":{"status":"gap"}}
```

Supported statuses: verified, gap, unknown. A verified control needs an evidence description, owner and review date. Missing controls are unknown, not passed. Exit 1 flags unresolved critical controls; exit 2 indicates malformed input. The demo deliberately has gaps. Five synthetic regression checks run without dependencies.

Evidence completeness is not a vulnerability test, risk score, certification or guarantee of readiness. Human reviewers must verify the referenced evidence and the actual control scope; this tool does not inspect dates, URLs, systems, or deployment configuration. Extend it to your environment and use the [OWASP GenAI Security Project](https://genai.owasp.org/) and [NIST AI RMF](https://www.nist.gov/itl/ai-risk-management-framework) as independent guidance.

## Connect with the maintainer

[Professional portfolio](https://umair-portfolio-brown-one.vercel.app/) · [Technical publications](https://umair-portfolio-brown-one.vercel.app/blog) · [Case studies](https://umair-portfolio-brown-one.vercel.app/case-studies) · [LinkedIn](https://www.linkedin.com/in/umair-inam-b1a064158/) · [Upwork](https://www.upwork.com/freelancers/~01d25155cf2184ac9c) · [CodeSync Labs](https://www.codesynclabsdev.com/) · [ReachFlyAI](https://reachflyai.com/) · [Discuss a project](https://calendly.com/umairinam76/30min)

Report issues with synthetic data or propose improvements. Do not share private customer information.
