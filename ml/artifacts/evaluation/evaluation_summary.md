# Measured E1–E5 Experimental Summary

| experiment | total_alerts | tp_confirmed | fp_noise | needs_review | precision | recall | f1_score | false_positive_rate | duplicate_findings | median_scan_duration_sec | ml_pr_auc |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E1_Semgrep_Only | 20 | 17 | 0 | 3 | 1.0 | 1.0 | 1.0 | 0.0 | 0 | 41.17 | nan |
| E2_OWASP_ZAP_Passive_Only | 197 | 0 | 53 | 144 | 0.0 | 0.0 | 0.0 | 1.0 | 3 | 11.53 | nan |
| E3_Combined_SAST_DAST | 217 | 17 | 53 | 147 | 0.2429 | 1.0 | 0.3908 | 1.0 | 3 | 40.18 | nan |
| E4_With_Correlation | 217 | 17 | 53 | 147 | 0.2429 | 1.0 | 0.3908 | 1.0 | 3 | 40.18 | nan |
| E5_SafeScope_RF_Prioritized | 12 | 12 | 0 | 0 | 1.0 | 0.7059 | 0.8276 | 0.0 | 3 | 40.18 | 0.3333 |
