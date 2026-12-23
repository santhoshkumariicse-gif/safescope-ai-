// =========================================================================
// CLEARLY LABELLED SAMPLE DATA — UI PREVIEW MODE ONLY
// Do NOT treat these records as real security scan outputs or research data.
// In normal authenticated mode, SafeScope AI fetches live data from FastAPI.
// =========================================================================

export const SAMPLE_LABEL = 'SAMPLE DATA (UI PREVIEW ONLY — NOT REAL SCAN RESULTS)';

export const SAMPLE_DASHBOARD = {
  summary: {
    repositories_count: 3,
    websites_count: 2,
    total_findings: 6,
    critical_high_count: 3,
    correlated_count: 1,
    scans_completed: 5,
    verified_count: 1,
    needs_review_count: 4,
  },
  severity_distribution: [
    { name: 'Critical', value: 1 },
    { name: 'High', value: 2 },
    { name: 'Medium', value: 2 },
    { name: 'Low', value: 1 },
  ],
  lifecycle_distribution: [
    { name: 'open', value: 4 },
    { name: 'reopened', value: 1 },
    { name: 'fixed', value: 1 },
  ],
  ml_distribution: [
    { name: 'likely_valid', value: 2 },
    { name: 'needs_manual_review', value: 3 },
    { name: 'likely_false_positive', value: 1 },
  ],
  recent_findings: [
    {
      id: 9001,
      title: '[SAMPLE] Potential SQL string interpolation in search endpoint',
      source: 'semgrep',
      category: 'sql_injection',
      severity: 'high',
      verification_status: 'unverified',
      lifecycle_status: 'open',
      ml_prediction: 'needs_manual_review',
      ml_confidence: null,
      file_path: 'src/routes/search.js',
      line_number: 42,
      endpoint: '/rest/products/search',
      rule_id: 'sample.sqli.string-format',
      created_at: '2026-12-20T10:15:00Z',
    },
    {
      id: 9002,
      title: '[SAMPLE] Reflected parameter in query response',
      source: 'owasp_zap',
      category: 'xss',
      severity: 'medium',
      verification_status: 'unverified',
      lifecycle_status: 'open',
      ml_prediction: 'needs_manual_review',
      ml_confidence: null,
      endpoint: '/api/echo?q=test',
      rule_id: 'zap-40012',
      created_at: '2026-12-20T10:30:00Z',
    },
  ],
  recent_scans: [
    {
      id: 501,
      scan_type: 'sast',
      status: 'completed',
      target_name: '[SAMPLE] juice-shop-lab',
      findings_count: 4,
      duration_seconds: 12.4,
      created_at: '2026-12-20T10:14:00Z',
    },
    {
      id: 502,
      scan_type: 'dast_passive',
      status: 'completed',
      target_name: '[SAMPLE] localhost-juice-shop',
      findings_count: 2,
      duration_seconds: 19.1,
      created_at: '2026-12-20T10:29:00Z',
    },
  ],
};

export const SAMPLE_REPOS = [
  {
    id: 1,
    name: '[SAMPLE] owasp-juice-shop-fork',
    github_url: 'https://github.com/example-org/juice-shop-fork',
    default_branch: 'main',
    is_authorized: true,
    webhook_active: true,
    last_scan_status: 'completed',
    created_at: '2026-12-18T09:00:00Z',
  },
];

export const SAMPLE_WEBSITES = [
  {
    id: 1,
    name: '[SAMPLE] Local OWASP Juice Shop Staging',
    url: 'http://localhost:3000',
    environment: 'staging',
    ownership_verified: true,
    active_scan_approved: false,
    verification_token: 'sample-token-preview',
    last_scan_status: 'completed',
    created_at: '2026-12-18T09:10:00Z',
  },
];
