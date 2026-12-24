# SafeScope AI — Final Submission Package Guide

**Repository:** `https://github.com/santhoshkumariicse-gif/safescope-ai-` (`main`)  
**Audited Data Baseline:** `docs/RESEARCH_AUDIT_REPORT.md` (original `ml/datasets/verified_findings.csv` preserved untouched; historical pre-audit metadata archived at `ml/artifacts/safescope_rf_metadata_v2_pre_audit.json`).

---

## Inventory & Verification Status

| Artifact | Purpose | Regenerate / Compile Command | Status |
| --- | --- | --- | --- |
| `submission/IEEE_SafeScope_AI.tex` | IEEEtran conference paper using audited metrics & honest limits | `pdflatex IEEE_SafeScope_AI && bibtex IEEE_SafeScope_AI && pdflatex IEEE_SafeScope_AI && pdflatex IEEE_SafeScope_AI` (or upload `submission/` + `ml/artifacts/evaluation/e1_e5_prf1.png` to Overleaf) | `PARTIALLY VERIFIED` *(No local `pdflatex`/`xelatex` installed — syntax reviewed, local PDF compile not run)* |
| `submission/references.bib` | 8 verified scholarly & official-tool citations (no fabricated DOIs) | Verified via publisher/official search on 2026-12-24 | `VERIFIED` |
| `submission/diagrams/*.mmd` (8 files) | Editable Mermaid architecture, workflow, sequence, ML/SHAP, use-case, component, deployment & ER diagrams | Paste into https://mermaid.live or render with `@mermaid-js/mermaid-cli` (`mmdc`) | `VERIFIED` |
| `submission/SafeScope_AI_Final_Presentation.pptx` | Exactly **12 slides** with audited numbers, chart & 4 genuine screenshots | `.\backend\.venv\Scripts\python.exe submission\build_presentation.py` | `VERIFIED` |
| `submission/build_presentation.py` | Editable Python (`python-pptx`) deck generator | Run above | `VERIFIED` |
| `submission/SAFE_SCOPE_AI_VIVA_QA.md` | **55 Q&As** (incl. 12 Difficult Examiner Questions) | Markdown editable directly | `VERIFIED` |
| `submission/screenshots/*.png` (6 files) | Genuine Chrome screenshots (`/login` + desktop/mobile UI Preview Mode) | Re-capture via browser / add live signed-in screenshots | `PARTIALLY VERIFIED` *(Live DB pages verified via API; browser shots used UI Preview Mode)* |
| `submission/UI_VERIFICATION_REPORT.md` | Console/network check, API checks & CSS polish log | Re-run UI checks after changes | `VERIFIED` |

## Remaining Manual Tasks Before Final Printing
1. Replace `[Author Name]`, `[Register No.]`, `[Supervisor Name]`, and `[Institution Name]` placeholders in `IEEE_SafeScope_AI.tex` and `build_presentation.py`.
2. Compile `IEEE_SafeScope_AI.tex` + `references.bib` in **Overleaf** (or install MiKTeX/TeX Live locally) and update the image path if uploading flat files to Overleaf.
3. Optional: Sign into `http://127.0.0.1:5173` directly to capture authenticated live PostgreSQL screenshots (and re-run `docker compose up -d --build frontend` once online to load the 4 CSS polish fixes into Nginx).
