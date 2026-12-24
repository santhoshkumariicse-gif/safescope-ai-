"""
Generate the 12-slide final-year academic presentation:
  submission/SafeScope_AI_Final_Presentation.pptx
Uses ONLY audited metrics from docs/RESEARCH_AUDIT_REPORT.md and real images
(e1_e5_prf1.png and genuine screenshots in submission/screenshots/ if present).
"""
from pathlib import Path
from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.util import Inches, Pt

ROOT = Path(__file__).resolve().parents[1]
SUB = Path(__file__).resolve().parent
OUT_PATH = SUB / "SafeScope_AI_Final_Presentation.pptx"
CHART_PATH = ROOT / "ml" / "artifacts" / "evaluation" / "e1_e5_prf1.png"
SHOTS_DIR = SUB / "screenshots"

# Dark cybersecurity palette matching the SafeScope AI UI
BG = RGBColor(6, 11, 20)
SURFACE = RGBColor(17, 28, 50)
CYAN = RGBColor(34, 211, 238)
WHITE = RGBColor(241, 245, 249)
MUTED = RGBColor(148, 163, 184)
EMERALD = RGBColor(16, 185, 129)
AMBER = RGBColor(245, 158, 11)
ROSE = RGBColor(244, 63, 94)


def set_bg(slide, color=BG):
    fill = slide.background.fill
    fill.solid()
    fill.fore_color.rgb = color


def add_header(slide, title, subtitle=None):
    bar = slide.shapes.add_shape(1, Inches(0), Inches(0), Inches(13.333), Inches(0.08))
    bar.fill.solid()
    bar.fill.fore_color.rgb = CYAN
    bar.line.fill.background()

    tb = slide.shapes.add_textbox(Inches(0.65), Inches(0.38), Inches(12.0), Inches(0.65))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = title
    p.font.size = Pt(28)
    p.font.bold = True
    p.font.color.rgb = WHITE

    if subtitle:
        sub = slide.shapes.add_textbox(Inches(0.65), Inches(0.95), Inches(12.0), Inches(0.4))
        sp = sub.text_frame.paragraphs[0]
        sp.text = subtitle
        sp.font.size = Pt(13)
        sp.font.color.rgb = CYAN


def add_bullets(slide, items, left=0.7, top=1.6, width=11.8, height=5.0, font_size=16):
    tb = slide.shapes.add_textbox(Inches(left), Inches(top), Inches(width), Inches(height))
    tf = tb.text_frame
    tf.word_wrap = True
    for i, text in enumerate(items):
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = f"•  {text}"
        p.font.size = Pt(font_size)
        p.font.color.rgb = WHITE
        p.space_after = Pt(10)


def add_card(slide, left, top, width, height, heading, body, accent=CYAN):
    box = slide.shapes.add_shape(5, Inches(left), Inches(top), Inches(width), Inches(height))
    box.fill.solid()
    box.fill.fore_color.rgb = SURFACE
    box.line.color.rgb = accent
    box.line.width = Pt(1.2)

    tb = slide.shapes.add_textbox(Inches(left + 0.22), Inches(top + 0.18), Inches(width - 0.44), Inches(height - 0.32))
    tf = tb.text_frame
    tf.word_wrap = True
    p0 = tf.paragraphs[0]
    p0.text = heading
    p0.font.size = Pt(14)
    p0.font.bold = True
    p0.font.color.rgb = accent
    p0.space_after = Pt(6)

    p1 = tf.add_paragraph()
    p1.text = body
    p1.font.size = Pt(12.5)
    p1.font.color.rgb = WHITE


def add_footer(slide, page_num):
    tb = slide.shapes.add_textbox(Inches(0.65), Inches(7.05), Inches(12.0), Inches(0.32))
    p = tb.text_frame.paragraphs[0]
    p.text = f"SafeScope AI  |  Final-Year Project  |  Audited Commit c664967  |  Slide {page_num} / 12"
    p.font.size = Pt(10)
    p.font.color.rgb = MUTED


def build():
    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[6]

    # Slide 1: Title
    s = prs.slides.add_slide(blank)
    set_bg(s)
    bar = s.shapes.add_shape(1, Inches(0), Inches(0), Inches(0.22), Inches(7.5))
    bar.fill.solid()
    bar.fill.fore_color.rgb = CYAN
    bar.line.fill.background()
    tb = s.shapes.add_textbox(Inches(1.0), Inches(1.7), Inches(11.3), Inches(1.8))
    tf = tb.text_frame
    tf.word_wrap = True
    p = tf.paragraphs[0]
    p.text = "SafeScope AI"
    p.font.size = Pt(48)
    p.font.bold = True
    p.font.color.rgb = CYAN
    p2 = tf.add_paragraph()
    p2.text = "An Event-Driven Evidence-Correlated Framework for Real-Time Web Application Vulnerability Detection Using Hybrid SAST-DAST and Explainable ML"
    p2.font.size = Pt(20)
    p2.font.color.rgb = WHITE
    p2.space_before = Pt(14)
    tb2 = s.shapes.add_textbox(Inches(1.0), Inches(4.5), Inches(11.0), Inches(1.8))
    tf2 = tb2.text_frame
    tf2.word_wrap = True
    for line in [
        "Team / Author: [Student Name(s) / Register No.]",
        "Guide: [Supervisor Name], [Department of CSE], [Institution Name]",
        "GitHub: https://github.com/santhoshkumariicse-gif/safescope-ai-   (branch: main, c664967)",
    ]:
        lp = tf2.add_paragraph() if tf2.paragraphs[0].text else tf2.paragraphs[0]
        lp.text = line
        lp.font.size = Pt(14)
        lp.font.color.rgb = MUTED
        lp.space_after = Pt(6)
    add_footer(s, 1)

    # Slide 2: Problem Statement & Motivation
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Problem Statement & Motivation", "Why continuous web security needs more than isolated scanners")
    add_bullets(s, [
        "Rapid CI/CD commits frequently introduce SQLi (CWE-89), path traversal (CWE-22/73), code injection (CWE-95), and open redirects (CWE-601).",
        "Point-in-time manual audits cannot keep pace with modern push / pull-request workflows.",
        "Running SAST or DAST alone leaves blind spots: SAST lacks runtime context; DAST misses code behind login walls.",
        "Raw scanner output creates alert fatigue: in our lab run, 484 ZAP alerts included 474 repeated URL occurrences across 5 rules.",
        "Security teams need traceable evidence, strict authorization controls, and transparent triage prioritization.",
    ])
    add_footer(s, 2)

    # Slide 3: Existing System Limitations & Research Gap
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Existing Limitations & Research Gap", "What open-source workflows typically miss")
    add_card(s, 0.7, 1.7, 3.8, 2.3, "Isolated Scanners", "SAST and DAST alerts are reviewed in separate silos without linking static sinks to dynamic endpoints.", ROSE)
    add_card(s, 4.75, 1.7, 3.8, 2.3, "Alert Fatigue & Noise", "Per-URL DAST alerts drown real code flaws unless deduplicated and grouped by root cause.", AMBER)
    add_card(s, 8.8, 1.7, 3.8, 2.3, "Opaque Triage Claims", "Conflating severity, ML probability, and verification status—or evaluating on leaked splits—misleads analysts.", CYAN)
    add_bullets(s, [
        "Research Gap: Few open-source platforms unify HMAC-verified event triggers, SSRF-safe DAST, same-app evidence correlation, SHAP explanations, and audited leakage-free metrics in one reproducible system.",
    ], top=4.6, font_size=15)
    add_footer(s, 3)

    # Slide 4: Proposed SafeScope AI Solution
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Proposed SafeScope AI Solution", "Human-in-the-loop hybrid security monitoring")
    add_bullets(s, [
        "Event-driven orchestration: HMAC-SHA256 GitHub webhooks → Redis → Celery workers → PostgreSQL.",
        "Hybrid scanning: Semgrep 1.190.0 (isolated venv, metrics off) + ownership-verified OWASP ZAP 2.17.1.",
        "Root-cause alert grouping: GET /api/v1/findings/grouped preserves every underlying Finding ID.",
        "Explainable correlation: Additive rule score with optional same_app_only scoping — never auto-confirms.",
        "Separate tracking: scanner severity, ML confidence, and human verification_status stored independently.",
        "SHAP TreeExplainer: shows top feature drivers with an explicit 'triage aid only, NOT proof' disclaimer.",
    ])
    add_footer(s, 4)

    # Slide 5: Objectives & Contributions
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Objectives & Verified Contributions")
    add_card(s, 0.7, 1.65, 5.7, 2.2, "Engineering Contributions", "• 8 loopback-isolated Docker containers\n• JWT + bcrypt + RBAC (admin / analyst / viewer)\n• SSRF, metadata IP & path-traversal guards\n• ReportLab PDF export & React/Tailwind UI", EMERALD)
    add_card(s, 6.9, 1.65, 5.7, 2.2, "Research Contributions", "• 504 raw → 499 deduped → 13 root-cause groups (97.39% drop)\n• Same-app correlation ablation (8.33% → 100% prec.)\n• Independent audit catching 7 metric/ML issues\n• Transparent disclosure of baseline > RF & limits", CYAN)
    add_card(s, 0.7, 4.25, 11.9, 1.9, "Quality Assurance", "9/9 automated pytest integration & security tests pass (auth/RBAC, SSRF, ownership, HMAC replay dedup, Semgrep path guard, correlation scoping, grouping, SHAP Pipeline unwrap, PDF export). Zero secrets tracked in Git.", WHITE)
    add_footer(s, 5)

    # Slide 6: Architecture & Tech Stack
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "System Architecture & Open-Source Stack", "8 editable Mermaid diagrams in submission/diagrams/")
    add_card(s, 0.7, 1.7, 3.8, 2.1, "Frontend & API", "React 18, Vite, Tailwind CSS, Lucide, Recharts, Nginx proxy (:5173)\nFastAPI 0.115, 34+ REST routes (:8000)", CYAN)
    add_card(s, 4.75, 1.7, 3.8, 2.1, "Data & Queue", "PostgreSQL 16 (10 ORM tables, internal only)\nRedis 7 + Celery 5.5 background workers", EMERALD)
    add_card(s, 8.8, 1.7, 3.8, 2.1, "Scanners & XAI", "Semgrep 1.190.0 (p/owasp-top-ten)\nOWASP ZAP 2.17.1 (:8080 lab)\nscikit-learn RF + SHAP TreeExplainer", AMBER)
    add_card(s, 0.7, 4.2, 11.9, 1.95, "Security Isolation Design", "Docker Compose bridge network (clgproject_default). Postgres & Redis expose NO host ports. ZAP, Juice Shop (:3000), and WebGoat (:8081) bind strictly to 127.0.0.1 loopback. Celery/FastAPI clamp httpx/httpcore logs to WARNING so API keys never log.", WHITE)
    add_footer(s, 6)

    # Slide 7: Event-Driven Workflow & Detection
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Event-Driven Workflow & Detection Pipeline")
    add_bullets(s, [
        "1. GitHub push / PR webhook hits POST /api/v1/webhooks/github (verified live: bad sig → 401, valid → 200, replay → duplicate_ignored).",
        "2. Event Manager records ScanJob (queued) and dispatches task to Redis / Celery worker.",
        "3. Worker enforces authorization, path traversal guard (SAST), or SSRF + ownership checks (DAST).",
        "4. Authoritative CWE-first normalizer fixed 65 ZAP CSP alerts misclassified as XSS.",
        "5. SHA-256 fingerprint tracks finding lifecycle across open → recurring → fixed → reopened.",
        "6. Post-scan hooks run rule-based correlation and ML scoring cleanly without auto-confirmation.",
    ])
    add_footer(s, 7)

    # Slide 8: Evidence Correlation, ML & SHAP
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Evidence Correlation, ML & Explainability")
    add_card(s, 0.7, 1.65, 5.7, 4.6, "Rule-Based Correlation Engine", "• Category match: +0.45\n• Canonical CWE match: +0.20\n• File/route token overlap: up to +0.25\n• Runtime parameter match: +0.10\n• Optional same_app_only=true scoping\n\nTop Pair (score 0.85, unverified):\nSAST #7 (routes/search.ts:23, CWE-89)\n↔ DAST #499 (/rest/products/search?q=, CWE-89)", CYAN)
    add_card(s, 6.9, 1.65, 5.7, 4.6, "Random Forest & SHAP TreeExplainer", "• 10 tabular features extracted per finding\n• Pipeline: SimpleImputer(median) → RF (200 trees)\n• Unwraps inner estimator for TreeExplainer\n• Example (#499, likely_valid, conf=0.665):\n   is_high_risk_category (+0.164)\n   severity_score (+0.137)\n   is_sast (-0.057)\n\nExplicit disclaimer: triage aid only — NOT proof.", AMBER)
    add_footer(s, 8)

    # Slide 9: Experimental Setup & Dataset
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Experimental Setup & Dataset (Audited)", "Strict separation across units of analysis")
    add_bullets(s, [
        "Host: Windows 10 Home (15.7 GB RAM, Intel Core i5-1334U, WSL 2, Docker 29.10.2).",
        "Authorized local targets: OWASP Juice Shop (:3000) & OWASP WebGoat (:8081).",
        "Scans run: 8 Semgrep scans (median 32.09 s), 2 passive ZAP scans (median 11.53 s), 1 rate-limited active ZAP scan on Juice Shop (3,257 reqs, 484 raw alerts).",
        "Units: 504 raw alerts → 499 deduplicated findings → 13 root-cause groups → 30 distinct ML feature vectors.",
        "Independent labels (n=499): 18 confirmed (17 Semgrep + 1 active ZAP SQLi #499), 337 needs_manual_review, 144 informational false positives (zap-10109).",
    ])
    add_footer(s, 9)

    # Slide 10: Audited Results, Comparisons & Limitations
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Audited Results & Honest Limitations", "Zero fabricated metrics • Pre-audit errors corrected")
    add_card(s, 0.7, 1.55, 6.2, 4.9, "Audited Key Numbers", "E1–E3 (Strict Precision TP/n | KL-P | Recall):\n• E1 Semgrep (n=20):  0.8500 | 1.0000 | 0.9444\n• E2 ZAP (n=479):     0.0021 | 0.0069 | 0.0556\n• E3 Combined (n=499):0.0361 | 0.1111 | 1.0000\n\nE4 Correlation Ablation:\n• Unscoped >=0.45 (9,580): 12 pairs (8.33% prec.)\n• Same-app >=0.45 (3,832):  2 pairs (50.0% prec.)\n• Same-app >=0.75 (3,832):  1 pair (100.0% prec.)\n\nE5 Held-Out WebGoat (n=12, single-class):\n• RF v2: 8/12 (66.67%, F1=0.4000, PR-AUC=N/A)\n• Rule Baseline: 11/12 (91.67%, F1=0.4783) ← Better", EMERALD)
    if CHART_PATH.exists():
        s.shapes.add_picture(str(CHART_PATH), Inches(7.15), Inches(1.65), width=Inches(5.55))
        cap = s.shapes.add_textbox(Inches(7.15), Inches(4.85), Inches(5.55), Inches(1.5))
        cp = cap.text_frame.paragraphs[0]
        cap.text_frame.word_wrap = True
        cp.text = "Key Audit Note: Chart above is archived pre-audit reference; table on left shows audited Strict Precision & leakage-free held-out E5. Label-proxy separability is 98.8% on 2 apps."
        cp.font.size = Pt(11.5)
        cp.font.color.rgb = AMBER
    add_footer(s, 10)

    # Slide 11: Real Dashboard Screenshots & Applications
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Live Dashboard Evidence & Applications", "Genuine screenshots from http://127.0.0.1:5173")
    pngs = sorted(SHOTS_DIR.glob("*.png")) if SHOTS_DIR.exists() else []
    if pngs:
        positions = [(0.65, 1.55), (6.75, 1.55), (0.65, 4.3), (6.75, 4.3)]
        for idx, pth in enumerate(pngs[:4]):
            lx, ty = positions[idx]
            s.shapes.add_picture(str(pth), Inches(lx), Inches(ty), width=Inches(5.8), height=Inches(2.5))
    else:
        add_bullets(s, [
            "Screenshots pending live capture (Docker Desktop was stopped during offline build step).",
            "Real-world use cases: student/dev DevSecOps labs, CI/CD pull-request gating, OWASP security training, auditable triage reporting.",
            "Re-run submission/build_presentation.py after placing genuine PNGs in submission/screenshots/.",
        ])
    add_footer(s, 11)

    # Slide 12: Conclusion, Future Scope & References
    s = prs.slides.add_slide(blank)
    set_bg(s)
    add_header(s, "Conclusion, Future Scope & References")
    add_card(s, 0.7, 1.65, 5.7, 4.8, "Conclusion & Future Work", "• Delivered working 8-container full-stack platform\n• Cut alert volume 97.39% via root-cause grouping\n• Eliminated cross-app correlation noise\n• Audited & corrected all 7 metric/ML issues\n\nFuture Scope:\n• Expand to 5–10 apps with non-proxy labels\n• Authenticated active DAST for WebGoat/SPAs\n• Multi-language AST taint graph mapping\n• Analyst active-learning feedback loop", CYAN)
    add_card(s, 6.9, 1.65, 5.7, 4.8, "Verified Key References", "1. Breiman (2001), Random Forests, Machine Learning 45(1), DOI: 10.1023/A:1010933404324\n\n2. Lundberg & Lee (2017), SHAP, NeurIPS 30, DOI: 10.48550/arXiv.1705.07874\n\n3. Lundberg et al. (2020), TreeExplainer, Nature Machine Intelligence 2:56–67, DOI: 10.1038/s42256-019-0138-9\n\n4. Pedregosa et al. (2011), Scikit-learn, JMLR 12:2825–2830\n\n5. OWASP Juice Shop, WebGoat, ZAP 2.17.1 & Semgrep CE 1.190.0 official docs", WHITE)
    add_footer(s, 12)

    prs.save(str(OUT_PATH))
    print(f"Saved {len(prs.slides)}-slide presentation to {OUT_PATH} (screenshots embedded: {min(len(pngs), 4)})")


if __name__ == "__main__":
    build()
