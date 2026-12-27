// Ownership comes from the original CLI session, not shared policies or self-reported content.
export const individualRequests = `FROM permission_requests r
  JOIN workload_sessions w ON w.id = r.session_id
  JOIN human_sessions h ON h.id = w.human_session_id
  JOIN decisions d ON d.request_id = r.id
  WHERE h.kind = 'cli' AND h.human_id = ? AND d.status = 'evaluated' AND d.outcome = 'require_approval'`;
export const awaitingDecision = " AND r.state = 'pending' AND r.approval_expires_at > ?";
export const newestFirst = 'ORDER BY r.created_at DESC, r.id DESC';
