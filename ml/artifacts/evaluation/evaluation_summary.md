# Measured E1–E5 Experimental Summary

| experiment | total_alerts | tp_confirmed | fp_noise | needs_review | precision | recall | f1_score | false_positive_rate | duplicate_findings | median_scan_duration_sec | ml_pr_auc |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| E1_Semgrep_Only | 20 | 17 | 0 | 3 | 1.0 | 0.9444 | 0.9714 | 0.0 | 0 | 32.09 | nan |
| E2_OWASP_ZAP_All | 479 | 1 | 144 | 334 | 0.0069 | 0.0556 | 0.0123 | 1.0 | 474 | 11.53 | nan |
| E3_Combined_SAST_DAST | 499 | 18 | 144 | 337 | 0.1111 | 1.0 | 0.2 | 1.0 | 486 | 20.93 | nan |
| E4_With_Correlation | 499 | 18 | 144 | 337 | 0.1111 | 1.0 | 0.2 | 1.0 | 486 | 20.93 | nan |
| E5_SafeScope_RF_Prioritized | 14 | 14 | 0 | 0 | 1.0 | 0.7778 | 0.875 | 0.0 | 486 | 20.93 | 0.3333 |
